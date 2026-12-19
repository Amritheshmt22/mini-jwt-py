"""Command line access: sign, verify, inspect.

    python -m jwtlite sign --key secret --claim sub=42 --expires-in 600
    python -m jwtlite verify --key secret --token eyJ...
    python -m jwtlite inspect --token eyJ...
"""

import argparse
import json
import sys
import time

from . import token as tokens
from .errors import InvalidToken


def _parse_claims(pairs):
    claims = {}
    for pair in pairs:
        if "=" not in pair:
            raise SystemExit(f"claim must be name=value, got {pair!r}")
        name, value = pair.split("=", 1)
        # Numbers are what claims like exp and iat have to be, so a bare number
        # becomes one. Anything else stays a string.
        try:
            claims[name] = int(value)
        except ValueError:
            claims[name] = value
    return claims


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m jwtlite")
    sub = parser.add_subparsers(dest="command", required=True)

    sign = sub.add_parser("sign", help="create a token")
    sign.add_argument("--key", required=True)
    sign.add_argument("--alg", default="HS256")
    sign.add_argument("--claim", action="append", default=[], metavar="NAME=VALUE")
    sign.add_argument("--expires-in", type=int, default=None, help="seconds from now")

    verify = sub.add_parser("verify", help="verify a token and print its claims")
    verify.add_argument("--key", required=True)
    verify.add_argument("--token", required=True)
    verify.add_argument("--aud", default=None)
    verify.add_argument("--iss", default=None)
    verify.add_argument("--leeway", type=int, default=0)

    show = sub.add_parser("inspect", help="decode without verifying")
    show.add_argument("--token", required=True)

    args = parser.parse_args(argv)

    if args.command == "sign":
        claims = _parse_claims(args.claim)
        if args.expires_in is not None:
            claims["exp"] = int(time.time()) + args.expires_in
        print(tokens.encode(claims, args.key, alg=args.alg))
        return 0

    if args.command == "verify":
        try:
            payload = tokens.decode(
                args.token,
                args.key,
                audience=args.aud,
                issuer=args.iss,
                leeway=args.leeway,
            )
        except InvalidToken as exc:
            print(f"invalid: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print(json.dumps(tokens.inspect(args.token), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
