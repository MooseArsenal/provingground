"""Run Proving Ground: `python -m server` (or `provingground-server`).

Environment:
  PROVINGGROUND_HOST            bind address (default 127.0.0.1)
  PROVINGGROUND_PORT            bind port (default 8040)
  PROVINGGROUND_DATA_DIR        where progress is kept (default ./data)
  PROVINGGROUND_ACCESS_TOKEN    require this bearer token on /api (24+ characters);
                                mandatory when binding anything but loopback
  PROVINGGROUND_TLS_CERT/KEY    paths to a cert/key to serve HTTPS
  PROVINGGROUND_BEHIND_TLS      set to 1 behind an HTTPS reverse proxy
  PROVINGGROUND_PUBLIC_HOST     extra host[:port] the app is reached at (behind a proxy)
  PROVINGGROUND_ALLOW_INSECURE  set to 1 to permit a non-loopback bind without TLS
  PROVINGGROUND_LIVE            set to 1 to allow checking fixes on a local kind cluster
                                (loopback binds only; needs Docker, kind and kubectl)
"""
import ipaddress
import os
import sys


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_bind(host: str, tls: bool, env=os.environ) -> str | None:
    """Return a reason to refuse this bind, or None when it is acceptable."""
    if is_loopback(host):
        return None
    if len(env.get("PROVINGGROUND_ACCESS_TOKEN", "")) < 24:
        return (f"Refusing to bind {host} without an access token.\n"
                "Proving Ground has no accounts: on a network, set "
                "PROVINGGROUND_ACCESS_TOKEN to a random value of 24+ characters.")
    if not tls and env.get("PROVINGGROUND_BEHIND_TLS") != "1" \
            and env.get("PROVINGGROUND_ALLOW_INSECURE") != "1":
        return (f"Refusing to bind {host} over plaintext HTTP.\n"
                "Set PROVINGGROUND_TLS_CERT and PROVINGGROUND_TLS_KEY, put it behind an HTTPS "
                "proxy (PROVINGGROUND_BEHIND_TLS=1), or, for a trusted private network only, "
                "set PROVINGGROUND_ALLOW_INSECURE=1.")
    return None


def main() -> None:
    import uvicorn

    host = os.environ.get("PROVINGGROUND_HOST", "127.0.0.1")
    port = int(os.environ.get("PROVINGGROUND_PORT", "8040"))
    cert, key = os.environ.get("PROVINGGROUND_TLS_CERT"), os.environ.get("PROVINGGROUND_TLS_KEY")
    tls = bool(cert and key)
    problem = check_bind(host, tls)
    if problem:
        sys.stderr.write(f"\n{problem}\n\n")
        raise SystemExit(2)
    os.environ.setdefault("PROVINGGROUND_HOST", host)
    os.environ.setdefault("PROVINGGROUND_PORT", str(port))
    ssl_kwargs = {"ssl_certfile": cert, "ssl_keyfile": key} if tls else {}
    uvicorn.run("server.app:app", host=host, port=port, server_header=False, **ssl_kwargs)


if __name__ == "__main__":
    main()
