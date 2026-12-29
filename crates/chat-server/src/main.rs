use anyhow::{Context, Result};
use chat_server::RegisterPolicy;
use chat_server::db::Database;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

enum AdminCmd {
    GenInvite(usize),
    ListInvites,
}

struct Args {
    addr: SocketAddr,
    stun_addr: SocketAddr,
    db: PathBuf,
    policy: RegisterPolicy,
    admin: Option<AdminCmd>,
}

fn parse_args() -> Result<Args> {
    let mut addr: SocketAddr = "0.0.0.0:9000".parse()?;
    let mut stun_addr: SocketAddr = "0.0.0.0:9001".parse()?;
    let mut db = PathBuf::from("data/chat_server.db");
    let mut policy = RegisterPolicy::default();
    let mut admin = None;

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
            "--disable-register" => {
                policy.disable_register = true;
            }
            "--invite-code" => {
                let v = it.next().context("missing value for --invite-code")?;
                let trimmed = v.trim().to_string();
                if trimmed.is_empty() {
                    anyhow::bail!("--invite-code cannot be empty");
                }
                policy.static_invite_code = Some(trimmed);
                policy.require_invite_code = true;
            }
            "--require-invite" => {
                policy.require_invite_code = true;
            }
            "--reg-limit-hour" => {
                let v = it.next().context("missing value for --reg-limit-hour")?;
                policy.reg_limit_per_hour = v
                    .parse()
                    .with_context(|| format!("invalid --reg-limit-hour {v}"))?;
            }
            "--reg-limit-day" => {
                let v = it.next().context("missing value for --reg-limit-day")?;
                policy.reg_limit_per_day = v
                    .parse()
                    .with_context(|| format!("invalid --reg-limit-day {v}"))?;
            }
            "--max-users" => {
                let v = it.next().context("missing value for --max-users")?;
                let n: usize = v
                    .parse()
                    .with_context(|| format!("invalid --max-users {v}"))?;
                policy.max_users = (n > 0).then_some(n);
            }
            "--gen-invite" => {
                let v = it.next().context("missing count for --gen-invite")?;
                let n: usize = v
                    .parse()
                    .with_context(|| format!("invalid --gen-invite count {v}"))?;
                if n == 0 || n > 1000 {
                    anyhow::bail!("--gen-invite count must be between 1 and 1000");
                }
                admin = Some(AdminCmd::GenInvite(n));
            }
            "--list-invites" => {
                admin = Some(AdminCmd::ListInvites);
            }
            "-h" | "--help" => {
                println!(
                    "chat-server\n\
                     \x20 --addr <IP:PORT>       TLS 1.3 binary TCP listen addr (default: 0.0.0.0:9000)\n\
                     \x20 --stun-addr <IP:PORT>  UDP STUN listen addr (default: 0.0.0.0:9001)\n\
                     \x20 --db <PATH>            SQLite db path (default: data/chat_server.db)\n\
                     \x20 --disable-register     Disable all new account registrations\n\
                     \x20 --invite-code <CODE>   Require invite code (accepts <CODE> or one-time DB codes)\n\
                     \x20 --require-invite       Require one-time invite code stored in SQLite\n\
                     \x20 --reg-limit-hour <N>   Max registrations per IP per hour (default: 3, 0=unlimited)\n\
                     \x20 --reg-limit-day <N>    Max registrations per IP per 24h (default: 8, 0=unlimited)\n\
                     \x20 --max-users <N>        Optional total user registration cap (0=unlimited)\n\
                     \x20 --gen-invite <N>       Generate N one-time invite codes in SQLite and exit\n\
                     \x20 --list-invites         List unused one-time invite codes in SQLite and exit"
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
        policy,
        admin,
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

    if let Some(cmd) = args.admin {
        let db = Database::open(&args.db)?;
        match cmd {
            AdminCmd::GenInvite(n) => {
                let codes = db.generate_invite_codes(n)?;
                println!("已生成 {} 个一次性邀请码（写入 {}）：", codes.len(), args.db.display());
                for code in codes {
                    println!("  {code}");
                }
            }
            AdminCmd::ListInvites => {
                let (unused, used) = db.list_invite_codes()?;
                println!(
                    "一次性邀请码统计（{}）：未使用 {} 个，已使用 {} 个",
                    args.db.display(),
                    unused.len(),
                    used
                );
                for code in unused {
                    println!("  {code}");
                }
            }
        }
        return Ok(());
    }

    let policy_summary = if args.policy.disable_register {
        "已关闭新注册".to_string()
    } else if args.policy.invite_required() {
        format!(
            "需邀请码（固定口令: {}，IP限流: {}/小时, {}/天）",
            if args.policy.static_invite_code.is_some() {
                "已配置"
            } else {
                "仅一次性库内码"
            },
            args.policy.reg_limit_per_hour,
            args.policy.reg_limit_per_day
        )
    } else {
        format!(
            "开放注册（IP限流: {}/小时, {}/天）",
            args.policy.reg_limit_per_hour, args.policy.reg_limit_per_day
        )
    };

    let server =
        chat_server::start_server_with_policy(args.addr, args.stun_addr, &args.db, args.policy)
            .await?;

    tracing::info!(
        "服务器启动成功！TLS 1.3 加密二进制 TCP: {} (证书指纹: {}) | P2P STUN UDP: {} (辅端口: {:?}) | 注册策略: {}",
        server.tcp_addr,
        server.server_fingerprint_sha256,
        server.stun_addr,
        server.stun_alt_addr,
        policy_summary
    );
    tracing::info!("按 Ctrl+C 停止服务");

    tokio::signal::ctrl_c().await?;
    server.shutdown();
    Ok(())
}
