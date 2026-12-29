use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

struct Args {
    addr: SocketAddr,
    stun_addr: SocketAddr,
    db: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut addr: SocketAddr = "0.0.0.0:9000".parse()?;
    let mut stun_addr: SocketAddr = "0.0.0.0:9001".parse()?;
    let mut db = PathBuf::from("data/chat_server.db");

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--addr" => {
                let v = it.next().context("missing value for --addr")?;
                addr = v.parse().with_context(|| format!("invalid --addr {v}"))?;
            }
            "--stun-addr" => {
                let v = it.next().context("missing value for --stun-addr")?;
                stun_addr = v
                    .parse()
                    .with_context(|| format!("invalid --stun-addr {v}"))?;
            }
            "--db" => {
                let v = it.next().context("missing value for --db")?;
                db = PathBuf::from(v);
            }
            "-h" | "--help" => {
                println!(
                    "chat-server\n  --addr <IP:PORT>       Encrypted TCP listen addr (default: 0.0.0.0:9000)\n  --stun-addr <IP:PORT>  UDP STUN listen addr (default: 0.0.0.0:9001)\n  --db <PATH>            SQLite db path (default: data/chat_server.db)"
                );
                std::process::exit(0);
            }
            other => {
                anyhow::bail!("unknown argument: {other} (use --help)");
            }
        }
    }
    Ok(Args {
        addr,
        stun_addr,
        db,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = parse_args()?;
    let server = chat_server::start_server(args.addr, args.stun_addr, &args.db).await?;

    tracing::info!(
        "服务器启动成功！TLS 1.3 加密二进制 TCP: {} (证书指纹: {}) | P2P STUN UDP: {} (辅端口: {:?})",
        server.tcp_addr,
        server.server_fingerprint_sha256,
        server.stun_addr,
        server.stun_alt_addr
    );
    tracing::info!("按 Ctrl+C 停止服务");

    tokio::signal::ctrl_c().await?;
    server.shutdown();
    Ok(())
}
