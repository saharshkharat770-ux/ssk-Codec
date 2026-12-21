"""SSK Command-Line Interface — Encode, Decode, Verify, Inspect, Analyze, Benchmark."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ssk.benchmarks import run_benchmark_suite
from ssk.checksums import sha256_file
from ssk.entropy import analyze_bytes, detect_container_signature
from ssk.format import inspect_ssk_bytes
from ssk.optimizer import decode_ssk_archival, optimize_archival
from ssk.stream import stream_decode_file, stream_encode_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ssk", description="SSK — Absolute Lossless Maximum-Compression Video Format CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enc = sub.add_parser("encode", help="Optimize & encode a file into .ssk v1.0 (strict lossless & smaller check)")
    p_enc.add_argument("input")
    p_enc.add_argument("output")
    p_enc.add_argument("--profile", choices=["standard", "advanced", "maximum"], default="advanced")
    p_enc.add_argument("--allow-larger", action="store_true", help="Write .ssk even if S_SSK >= S_original (for archival inspection)")
    p_enc.add_argument("--stream", action="store_true", help="Use chunked streaming encoder (bounded RAM for multi-GB files)")
    p_enc.add_argument("--chunk-mb", type=int, default=4)

    p_dec = sub.add_parser("decode", help="Decode and SHA-256 verify an .ssk v1.0 file")
    p_dec.add_argument("input")
    p_dec.add_argument("output")
    p_dec.add_argument("--stream", action="store_true")

    p_ins = sub.add_parser("inspect", help="Validate CRCs and inspect .ssk binary structure")
    p_ins.add_argument("input")

    p_an = sub.add_parser("analyze", help="Compute Shannon H0, H1, autocorrelation, and compressibility")
    p_an.add_argument("input")

    p_bm = sub.add_parser("bench", help="Run real benchmark suite comparing SSK vs standard codecs")
    p_bm.add_argument("--profile", choices=["standard", "advanced", "maximum"], default="standard")

    args = parser.parse_args(argv)

    if args.cmd == "encode":
        if args.stream:
            res = stream_encode_file(args.input, args.output, chunk_size=args.chunk_mb << 20)
            print(json.dumps(res, indent=2))
            return 0 if res["status"] == "COMPLETED" else 1
        data = Path(args.input).read_bytes()
        res = optimize_archival(data, filename=Path(args.input).name, profile=args.profile)
        ssk_bytes = res.pop("ssk_bytes")
        print(json.dumps({k: v for k, v in res.items() if k != "candidates"}, indent=2))
        if res["strict_smaller_accepted"] or (args.allow_larger and ssk_bytes is not None and res["strict_lossless_verified"]):
            Path(args.output).write_bytes(ssk_bytes)
            print(f"\nWrote {len(ssk_bytes):,} bytes -> {args.output}")
            return 0
        print("\nREFUSED: No verified candidate was strictly smaller than original. Use --allow-larger to emit anyway.", file=sys.stderr)
        return 2

    if args.cmd == "decode":
        if args.stream:
            res = stream_decode_file(args.input, args.output)
            print(json.dumps(res, indent=2))
            return 0 if res["verified"] else 1
        raw = decode_ssk_archival(Path(args.input).read_bytes())
        Path(args.output).write_bytes(raw)
        print(f"Decoded & SHA-256 verified {len(raw):,} bytes -> {args.output} ({sha256_file(args.output)})")
        return 0

    if args.cmd == "inspect":
        info = inspect_ssk_bytes(Path(args.input).read_bytes())
        print(json.dumps(info, indent=2))
        return 0

    if args.cmd == "analyze":
        data = Path(args.input).read_bytes()
        print(json.dumps({"container": detect_container_signature(data, Path(args.input).name), "analysis": analyze_bytes(data)}, indent=2))
        return 0

    if args.cmd == "bench":
        print(json.dumps(run_benchmark_suite(profile=args.profile), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
