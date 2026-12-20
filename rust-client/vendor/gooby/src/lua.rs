use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use anyhow::{anyhow, bail, Context, Result};
use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, String as LuaString, Table, Value, VmState};

use crate::tls::fragment_tls_sni_record;

const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_CHUNKS: usize = 4096;
const MAX_LUA_MEMORY_BYTES: usize = 4 * 1024 * 1024;
const INSTRUCTION_HOOK_STEP: u32 = 10_000;
const MAX_LOAD_INSTRUCTIONS: usize = 500_000;
const MAX_PROCESS_INSTRUCTIONS: usize = 200_000;

#[derive(Debug, Clone)]
pub struct TransformPlan {
    pub chunks: Vec<Vec<u8>>,
    pub low_ttl_first: bool,
    pub delay_ms: u64,
}

impl TransformPlan {
    pub fn passthrough(data: &[u8]) -> Self {
        Self {
            chunks: vec![data.to_vec()],
            low_ttl_first: false,
            delay_ms: 0,
        }
    }
}

/// One Lua VM per custom-strategy TCP connection. This lets scripts keep state
/// in globals/upvalues between packets/chunks without sharing state across users.
pub struct LuaProcessor {
    lua: Lua,
    process: Function,
    host: String,
    port: u16,
    sequence: u64,
    instruction_budget: Arc<AtomicUsize>,
    instruction_count: Arc<AtomicUsize>,
}

impl LuaProcessor {
    pub fn new(source: &str, script_name: &str, host: &str, port: u16) -> Result<Self> {
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::BIT,
            LuaOptions::default(),
        )
        .context("initializing sandboxed Lua VM")?;

        // `luaopen_base` is always loaded by mlua and exposes dynamic code/file loaders;
        // strip them explicitly alongside any unrequested modules.
        {
            let globals = lua.globals();
            for symbol in [
                "dofile",
                "loadfile",
                "load",
                "loadstring",
                "require",
                "module",
                "os",
                "io",
                "package",
                "debug",
                "ffi",
                "jit",
            ] {
                globals.set(symbol, Value::Nil)?;
            }
        }

        // LuaJIT on 64-bit targets may manage its own internal allocator when GC64 is used,
        // in which case mlua returns MemoryControlNotAvailable; ignore only that case.
        if let Err(err) = lua.set_memory_limit(MAX_LUA_MEMORY_BYTES) {
            if !matches!(err, mlua::Error::MemoryControlNotAvailable) {
                return Err(err).context("setting Lua VM memory limit");
            }
        }

        let instruction_count = Arc::new(AtomicUsize::new(0));
        let instruction_budget = Arc::new(AtomicUsize::new(MAX_LOAD_INSTRUCTIONS));
        {
            let count = Arc::clone(&instruction_count);
            let budget = Arc::clone(&instruction_budget);
            lua.set_hook(
                HookTriggers::new().every_nth_instruction(INSTRUCTION_HOOK_STEP),
                move |_lua, _debug| {
                    let executed = count.fetch_add(INSTRUCTION_HOOK_STEP as usize, Ordering::Relaxed)
                        + INSTRUCTION_HOOK_STEP as usize;
                    if executed > budget.load(Ordering::Relaxed) {
                        return Err(mlua::Error::RuntimeError(
                            "Lua instruction limit exceeded".to_string(),
                        ));
                    }
                    Ok(VmState::Continue)
                },
            );
        }

        install_gooby_api(&lua)?;

        instruction_count.store(0, Ordering::Relaxed);
        instruction_budget.store(MAX_LOAD_INSTRUCTIONS, Ordering::Relaxed);
        lua.load(source)
            .set_name(script_name)
            .exec()
            .with_context(|| format!("executing {script_name}"))?;

        let process: Function = lua
            .globals()
            .get("process")
            .with_context(|| format!("{script_name} must define function process(packet, ctx)"))?;

        Ok(Self {
            lua,
            process,
            host: host.to_owned(),
            port,
            sequence: 0,
            instruction_budget,
            instruction_count,
        })
    }

    pub fn process(&mut self, packet: &[u8], first: bool) -> Result<TransformPlan> {
        let ctx = self.lua.create_table()?;
        ctx.set("host", self.host.as_str())?;
        ctx.set("port", self.port)?;
        ctx.set("direction", "client_to_server")?;
        ctx.set("first", first)?;
        ctx.set("sequence", self.sequence)?;

        let packet_value = self.lua.create_string(packet)?;
        self.instruction_count.store(0, Ordering::Relaxed);
        self.instruction_budget
            .store(MAX_PROCESS_INSTRUCTIONS, Ordering::Relaxed);
        let value: Value = self.process.call((packet_value, ctx))?;
        self.sequence = self.sequence.saturating_add(1);
        parse_return(value, packet)
    }
}

fn install_gooby_api(lua: &Lua) -> Result<()> {
    let api = lua.create_table()?;
    let fragment = lua.create_function(|lua, (packet, chunk_size): (LuaString, Option<usize>)| {
        let bytes = packet.as_bytes();
        let Some(chunks) = fragment_tls_sni_record(bytes.as_ref(), chunk_size.unwrap_or(2)) else {
            return Ok(Value::Nil);
        };
        let table = lua.create_table()?;
        for (index, chunk) in chunks.into_iter().enumerate() {
            table.set(index + 1, lua.create_string(&chunk)?)?;
        }
        Ok(Value::Table(table))
    })?;
    api.set("fragment_tls_sni", fragment)?;
    lua.globals().set("gooby", api)?;
    Ok(())
}

fn parse_return(value: Value, original: &[u8]) -> Result<TransformPlan> {
    match value {
        Value::Nil => Ok(TransformPlan::passthrough(original)),
        Value::String(s) => Ok(TransformPlan {
            chunks: vec![s.as_bytes().to_vec()],
            low_ttl_first: false,
            delay_ms: 0,
        }),
        Value::Table(table) => parse_table(table, original),
        other => bail!(
            "process() must return nil, a binary string, or a table; got {}",
            other.type_name()
        ),
    }
}

fn parse_table(table: Table, original: &[u8]) -> Result<TransformPlan> {
    if table.get::<Option<bool>>("drop")?.unwrap_or(false) {
        return Ok(TransformPlan {
            chunks: Vec::new(),
            low_ttl_first: false,
            delay_ms: 0,
        });
    }

    let low_ttl_first = table
        .get::<Option<bool>>("low_ttl_first")?
        .unwrap_or(false);
    let delay_ms = table
        .get::<Option<u64>>("delay_ms")?
        .unwrap_or(0)
        .min(5_000);

    let chunks_table = table.get::<Option<Table>>("chunks")?;
    let has_explicit_chunks = chunks_table.is_some();
    let source_table = chunks_table.unwrap_or_else(|| table.clone());
    let mut chunks = Vec::new();
    let mut total = 0usize;

    for value in source_table.sequence_values::<Value>() {
        if chunks.len() >= MAX_OUTPUT_CHUNKS {
            bail!("Lua plan exceeds {MAX_OUTPUT_CHUNKS} chunks");
        }
        let value = value?;
        let Value::String(s) = value else {
            bail!("every Lua chunk must be a binary string");
        };
        let bytes = s.as_bytes();
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| anyhow!("Lua output length overflow"))?;
        if total > MAX_OUTPUT_BYTES {
            bail!("Lua plan exceeds {MAX_OUTPUT_BYTES} output bytes");
        }
        chunks.push(bytes.to_vec());
    }

    if chunks.is_empty() {
        if has_explicit_chunks {
            return Ok(TransformPlan {
                chunks,
                low_ttl_first,
                delay_ms,
            });
        }
        return Ok(TransformPlan::passthrough(original));
    }

    Ok(TransformPlan {
        chunks,
        low_ttl_first,
        delay_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_rejects_dangerous_stdlib_and_infinite_loops() {
        let malicious_scripts = [
            "function process(pkt, ctx) os.execute('echo pwned'); return pkt end",
            "function process(pkt, ctx) return io.popen('id'):read('*a') end",
            "function process(pkt, ctx) local m = require('os'); return pkt end",
            "function process(pkt, ctx) local f = loadfile('/etc/passwd'); return pkt end",
            "function process(pkt, ctx) while true do end end",
            "while true do end function process(pkt, ctx) return pkt end",
        ];

        for (idx, script) in malicious_scripts.iter().enumerate() {
            let result = LuaProcessor::new(script, "evil.lua", "example.com", 443)
                .and_then(|mut proc| proc.process(b"hello", true));
            assert!(
                result.is_err(),
                "malicious script #{idx} unexpectedly succeeded"
            );
        }
    }

    #[test]
    fn sandbox_allows_valid_gooby_fragment_tls_sni_strategy() {
        let script = r#"
function process(packet, ctx)
    if not ctx.first then
        return packet
    end
    local chunks = gooby.fragment_tls_sni(packet, 2)
    if chunks == nil then
        return {
            chunks = { string.sub(packet, 1, 2), string.sub(packet, 3) },
            low_ttl_first = false,
            delay_ms = 5,
        }
    end
    return {
        chunks = chunks,
        low_ttl_first = true,
        delay_ms = 10,
    }
end
"#;
        let mut proc = LuaProcessor::new(script, "valid.lua", "turn.vk.com", 443).unwrap();
        let plan = proc.process(b"abcdef", true).unwrap();
        assert_eq!(plan.chunks, vec![b"ab".to_vec(), b"cdef".to_vec()]);
        assert_eq!(plan.delay_ms, 5);
        assert!(!plan.low_ttl_first);

        // Verify gooby.fragment_tls_sni actually splits a real TLS ClientHello with SNI.
        let sni_host = b"turn.vk.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni_host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes()); // server_name
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        body.push(1);
        body.push(0); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hs_len = body.len() as u32;
        handshake.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut tls_record = Vec::new();
        tls_record.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        tls_record.extend_from_slice(&handshake);

        let tls_plan = proc.process(&tls_record, true).unwrap();
        assert!(tls_plan.chunks.len() > 1, "expected SNI fragmentation");
        assert!(tls_plan.low_ttl_first);
        let reassembled_payload: Vec<u8> = tls_plan
            .chunks
            .iter()
            .flat_map(|c| c[5..].iter().copied())
            .collect();
        assert_eq!(reassembled_payload, handshake);
    }

    #[test]
    fn sandbox_memory_limit_blocks_memory_bomb() {
        let script = r#"
function process(packet, ctx)
    local t = {}
    local chunk = string.rep("A", 65536)
    for i = 1, 512 do
        t[i] = chunk .. tostring(i)
    end
    return packet
end
"#;
        let result = LuaProcessor::new(script, "oom.lua", "example.com", 443)
            .and_then(|mut proc| proc.process(b"hello", true));
        assert!(result.is_err(), "memory bomb should be rejected");
    }
}
