use std::io::{self, BufRead, BufReader, Write};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use dsh_lan_share_core::{
    BoundServer, ControlCommand, ControlEvent, ShareConfig, StartupInfo, run_bound_server,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_START_LINE_BYTES: usize = 1024 * 1024;
const MAX_CONTROL_LINE_BYTES: usize = 8 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::from(2),
    }
}

fn run() -> Result<(), ()> {
    let stdin = io::stdin();
    let mut input = BufReader::new(stdin);
    let first_line = read_line_limited(&mut input, MAX_START_LINE_BYTES)
        .map_err(|_| {
            write_error(
                "start",
                "INVALID_START",
                "failed to read startup configuration",
            );
        })?
        .ok_or_else(|| {
            write_error(
                "start",
                "MISSING_START",
                "startup configuration is required",
            );
        })?;

    let config = parse_start(&first_line).map_err(|(code, message)| {
        write_error("start", code, message);
    })?;
    let bound = BoundServer::bind(config).map_err(|error| {
        write_error("start", "START_FAILED", &error.to_string());
    })?;
    write_started(bound.startup_info()).map_err(|_| ())?;

    let (commands_tx, commands_rx) = mpsc::channel();
    thread::spawn(move || read_commands(input, commands_tx));
    run_bound_server(bound, commands_rx, write_control_event);
    Ok(())
}

fn parse_start(line: &str) -> Result<ShareConfig, (&'static str, &'static str)> {
    let mut value: Value =
        serde_json::from_str(line).map_err(|_| ("INVALID_START", "startup JSON is invalid"))?;
    let object = value
        .as_object_mut()
        .ok_or(("INVALID_START", "startup configuration must be an object"))?;
    let command = object
        .remove("command")
        .and_then(|value| value.as_str().map(str::to_owned));
    if command.as_deref() != Some("start") {
        return Err(("INVALID_START", "the first command must be start"));
    }
    serde_json::from_value(Value::Object(object.clone()))
        .map_err(|_| ("INVALID_START", "startup configuration is invalid"))
}

fn read_commands<R: BufRead>(mut input: R, sender: mpsc::Sender<ControlCommand>) {
    loop {
        match read_line_limited(&mut input, MAX_CONTROL_LINE_BYTES) {
            Ok(Some(line)) => {
                let Ok(command) = serde_json::from_str::<WireCommand>(&line) else {
                    eprintln!("dsh-lan-share-core: ignored invalid control command");
                    continue;
                };
                let Ok(id) = validate_id(command.id) else {
                    eprintln!("dsh-lan-share-core: ignored control command with invalid id");
                    continue;
                };
                let command = match command.command.as_str() {
                    "status" => ControlCommand::Status { id },
                    "shutdown" => ControlCommand::Shutdown { id },
                    _ => {
                        eprintln!("dsh-lan-share-core: ignored unknown control command");
                        continue;
                    }
                };
                if sender.send(command).is_err() {
                    return;
                }
            }
            Ok(None) => {
                let _ = sender.send(ControlCommand::Shutdown { id: String::new() });
                return;
            }
            Err(_) => {
                eprintln!("dsh-lan-share-core: control input was incomplete or too large");
                let _ = sender.send(ControlCommand::Shutdown { id: String::new() });
                return;
            }
        }
    }
}

fn validate_id(id: String) -> Result<String, ()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Err(())
    } else {
        Ok(id)
    }
}

fn read_line_limited<R: BufRead>(reader: &mut R, maximum: usize) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                line_to_string(line).map(Some)
            };
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        let content = newline.map_or(available, |position| &available[..position]);
        if line.len().saturating_add(content.len()) > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "line exceeds limit",
            ));
        }
        line.extend_from_slice(content);
        reader.consume(consumed);
        if newline.is_some() {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return line_to_string(line).map(Some);
        }
    }
}

fn line_to_string(line: Vec<u8>) -> io::Result<String> {
    String::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "line is not UTF-8"))
}

#[derive(Deserialize)]
struct WireCommand {
    command: String,
    id: String,
}

fn write_started(info: &StartupInfo) -> io::Result<()> {
    write_event(&StartedEvent {
        event: "started",
        info,
    })
}

fn write_control_event(event: ControlEvent) {
    let result = match event {
        ControlEvent::Status { id, status } => write_event(&StatusEvent {
            event: "status",
            id,
            file_count: status.file_count,
            dir_count: status.dir_count,
        }),
        ControlEvent::Shutdown { id } if id.is_empty() => Ok(()),
        ControlEvent::Shutdown { id } => write_event(&ShutdownEvent {
            event: "shutdown",
            id,
        }),
    };
    if let Err(error) = result {
        eprintln!("dsh-lan-share-core: failed to write control event: {error}");
    }
}

fn write_error(stage: &str, code: &str, message: &str) {
    let _ = write_event(&ErrorEvent {
        event: "error",
        stage,
        code,
        message,
    });
}

fn write_event<T: Serialize>(event: &T) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, event).map_err(io::Error::other)?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

#[derive(Serialize)]
struct StartedEvent<'a> {
    event: &'static str,
    #[serde(flatten)]
    info: &'a StartupInfo,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusEvent {
    event: &'static str,
    id: String,
    file_count: u64,
    dir_count: u64,
}

#[derive(Serialize)]
struct ShutdownEvent {
    event: &'static str,
    id: String,
}

#[derive(Serialize)]
struct ErrorEvent<'a> {
    event: &'static str,
    stage: &'a str,
    code: &'a str,
    message: &'a str,
}
