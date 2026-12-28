#!/usr/bin/env python3
"""PortWatch entry point.

Usage:
    python main.py                     # interactive CLI menu (Windows-native)
    python main.py --mock              # interactive CLI menu with mock data
    python main.py --web               # launch Local Web Dashboard on http://127.0.0.1:8000
    python main.py --web --mock        # launch Local Web Dashboard with mock data
    python main.py --web --port 8080   # launch on custom port
"""
import argparse
import sys
from pathlib import Path

# Add src to python path when running from source
if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from portwatch.banner import display_cli_banner  # noqa: E402
from portwatch.logging_setup import setup_logging  # noqa: E402
from portwatch.menu import PortWatchApp  # noqa: E402
from portwatch.paths import get_runtime_dir  # noqa: E402


def run_web_dashboard(
    host: str = "127.0.0.1",
    port: int = 8000,
    use_mock: bool = False,
    ssl_certfile: str | None = None,
    ssl_keyfile: str | None = None,
    open_browser: bool = False,
    verbose: bool = False,
) -> None:
    """Launch the local FastAPI web dashboard."""
    try:
        import uvicorn
        from portwatch.service import PortWatchService
        from portwatch.web.app import create_app
    except ImportError as exc:
        print(f"Error starting web server: {exc}")
        print("Please install web requirements: pip install fastapi uvicorn jinja2")
        sys.exit(1)

    service = PortWatchService(use_mock=use_mock)
    app = create_app(service=service)

    print("\n" + "=" * 60)
    print("  PortWatch — Security Assessment & Fleet Dashboard")
    print(f"  Bind URL:  http://{host}:{port}")
    if host in ("0.0.0.0", "::"):
        import socket
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                lan_ip = s.getsockname()[0]
        except Exception:
            lan_ip = "127.0.0.1"
        print(f"  LAN URL:   http://{lan_ip}:{port}")
        print(f"  Fleet UI:  http://{lan_ip}:{port}/fleet")
        import os
        import secrets
        if os.getenv("PORTWATCH_AUTH_ENABLED", "0") in ("1", "true", "yes"):
            if not os.getenv("PORTWATCH_ADMIN_API_KEY"):
                gen_key = f"pw_admin_{secrets.token_urlsafe(16)}"
                app.state.security_manager.register_api_key(gen_key, principal_id="lan_admin", role=app.state.security_manager.verify_api_key("pw_admin_secret_key_default").role)
                print(f"  LAN Key  : {gen_key} (auto-generated for this session)")
            print("  Security:  LAN Binding + RBAC Auth ENABLED (IPFirewall Active)")
        else:
            print("  Security:  LAN Binding (WARNING: Set PORTWATCH_AUTH_ENABLED=1 for strict RBAC)")
    else:
        print(f"  API Docs:  http://{host}:{port}/docs")
        print(f"  Security:  Strict Localhost Binding ({host})")
    print(f"  Mode:      {'MOCK DATA' if use_mock else 'WINDOWS NATIVE'}")
    print("=" * 60 + "\n")

    uvicorn_kwargs: dict[str, object] = {
        "host": host,
        "port": port,
        "log_level": "info" if verbose else "warning",
        "access_log": bool(verbose),
    }
    if ssl_certfile and ssl_keyfile:
        uvicorn_kwargs["ssl_certfile"] = ssl_certfile
        uvicorn_kwargs["ssl_keyfile"] = ssl_keyfile

    if open_browser:
        import threading
        import webbrowser
        scheme = "https" if (ssl_certfile and ssl_keyfile) else "http"
        target_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        threading.Timer(1.2, lambda: webbrowser.open(f"{scheme}://{target_host}:{port}")).start()

    uvicorn.run(app, **uvicorn_kwargs)


def run_oneshot_scan(
    *,
    use_mock: bool = False,
    rules_path: str | None = None,
    export_reports: bool = True,
    quiet: bool = False,
) -> dict[str, object]:
    """Run non-interactive one-shot assessment for CI/Task Scheduler automation."""
    from portwatch import rules as rules_mod
    from portwatch.service import PortWatchService

    svc = PortWatchService(use_mock=use_mock, engagement_name="OneShot Audit")
    if rules_path:
        svc.ruleset = rules_mod.load_rules(Path(rules_path))

    devices = svc.run_usb_recon(use_mock=use_mock)
    hid_findings = svc.run_hid_assessment()
    controls = svc.run_control_validation()
    exfil_findings = svc.run_exfiltration_analysis()
    deep_findings = svc.run_deep_physical_and_post_unplug()
    events = svc.run_event_investigation(max_records=50, usb_only=True, use_mock=use_mock)
    svc.save_session_to_db()
    artifacts = svc.generate_all_reports() if export_reports else {}
    summary = svc.get_session_summary()

    if not quiet:
        print(
            f"[+] One-shot scan complete | Devices: {len(devices)} | "
            f"Findings: {len(svc.session.findings)} (HID: {len(hid_findings)}, Exfil: {len(exfil_findings)}, Deep: {len(deep_findings)}) | "
            f"Controls: {len(controls)} | Events: {len(events)}"
        )
        if artifacts:
            print(f"[+] Reports saved in: {svc.output_dir}")
    return {"summary": summary, "artifacts": artifacts, "output_dir": str(svc.output_dir)}


def main() -> None:
    parser = argparse.ArgumentParser(description="PortWatch — Windows Security Assessment Toolkit")
    parser.add_argument("--mock", action="store_true", help="Force mock data (for testing or non-Windows)")
    parser.add_argument("--web", action="store_true", help="Start local web dashboard instead of CLI menu")
    parser.add_argument("--cli", action="store_true", help="Force interactive CLI menu (default when running .py)")
    parser.add_argument("--open-browser", action="store_true", help="Automatically open web dashboard in default browser")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind web server (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port to bind web server (default: 8000)")
    parser.add_argument("--ssl-certfile", default=None, help="Path to TLS certificate file for HTTPS web server")
    parser.add_argument("--ssl-keyfile", default=None, help="Path to TLS private key file for HTTPS web server")
    parser.add_argument("--scan", action="store_true", help="Run non-interactive one-shot security scan and exit")
    parser.add_argument("--no-export", action="store_true", help="Skip generating HTML/PDF/CSV/JSON report files in --scan mode")
    parser.add_argument("--rules", default=None, help="Path to external rules.json file")
    parser.add_argument("--quiet", action="store_true", help="Suppress banner and non-essential console output")
    parser.add_argument("--verbose", action="store_true", help="Enable detailed console and HTTP access logging")
    parser.add_argument("--agent", action="store_true", help="Run as headless enterprise background fleet agent")
    parser.add_argument("--server-url", default="http://127.0.0.1:8000", help="Central controller server URL for agent")
    parser.add_argument("--enroll-token", default="DEFAULT_CORP_ENROLL_TOKEN", help="Corporate enrollment token")
    parser.add_argument("--poll-interval", type=float, default=5.0, help="Agent heartbeat/job poll interval in seconds (default: 5.0)")
    parser.add_argument("--ca-cert", default=None, help="Custom CA certificate bundle path for HTTPS controller verification")
    parser.add_argument("--auto-quarantine", action="store_true", help="Enable live PnP quarantine on agent")

    args = parser.parse_args()
    # When double-clicking the frozen .exe with no flags, launch Web Dashboard & open browser
    if getattr(sys, "frozen", False) and len(sys.argv) == 1:
        args.web = True
        args.open_browser = True

    if not args.quiet:
        display_cli_banner()

    base_dir = get_runtime_dir()
    logs_dir = base_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    setup_logging(logs_dir, verbose=args.verbose, quiet=args.quiet)

    if args.scan:
        run_oneshot_scan(
            use_mock=args.mock,
            rules_path=args.rules,
            export_reports=not args.no_export,
            quiet=args.quiet,
        )
        return

    if args.agent:
        from portwatch.agent import AgentConfig, PortWatchFleetAgent
        cfg = AgentConfig(
            controller_url=args.server_url,
            enrollment_token=args.enroll_token,
            heartbeat_interval_sec=args.poll_interval,
            auto_quarantine=args.auto_quarantine,
            ca_cert=args.ca_cert,
        )
        agent = PortWatchFleetAgent(cfg)
        print(
            f"[*] Starting PortWatch Fleet Agent\n"
            f"    Host / IP  : {agent.config.hostname} ({agent.config.ip_address})\n"
            f"    Controller : {cfg.controller_url}\n"
            f"    Local Logs : {logs_dir}\n"
            f"    Local Out  : {base_dir / 'reports'}"
        )
        agent.start()
        try:
            import time
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] Stopping Fleet Agent...")
            agent.stop()
            sys.exit(0)

    if args.web and not args.cli:
        run_web_dashboard(
            host=args.host,
            port=args.port,
            use_mock=args.mock,
            ssl_certfile=args.ssl_certfile,
            ssl_keyfile=args.ssl_keyfile,
            open_browser=args.open_browser,
            verbose=args.verbose,
        )
    else:
        app = PortWatchApp(use_mock=args.mock)
        app.run()


if __name__ == "__main__":
    main()
