"""Itensoft SGD 文件解密命令行工具。

用法:
    python cli.py <sgd文件> [--key-source HEX16] [--offset N] [--footer N] [--out 输出文件]

说明:
    - RC4 密钥 = derive_key(key_source), 其中
        key[i] = key_source[i] ^ b"qiuwenqiao"[i % 10]
    - key_source 为 16 字节密钥源 (God.dll 全局对象 0x100457bc+0x5)
    - 无许可/无加密锁时, key_source = 默认值 (0x10045dd4 初始值), 密钥固定
    - 有加密锁时, key_source 由 LoadLicense 从注册表/加密锁填充, 需动态获取
    - --footer 指定文件末尾元数据块大小 (默认 0x2c8 = 712, 见 MakeSGDFile 写文件)
"""

import argparse
import sys

from tools.rc4 import crypt as rc4_crypt
from tools.sgd import DEFAULT_KEY_SOURCE, TRAILER_SIZE, derive_key


def parse_hex_key_source(raw: str) -> bytes:
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        sys.exit("--key-source 必须是 16 字节的十六进制字符串 (32 个 hex 字符)")
    if len(data) != 16:
        sys.exit(f"--key-source 长度必须为 16 字节, 当前 {len(data)} 字节")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Itensoft SGD 文件解密")
    parser.add_argument("sgd_file", help="待解密的 .sgd 文件路径")
    parser.add_argument("--key-source", help="16 字节密钥源 (hex, 默认用无许可时的固定值)")
    parser.add_argument("--offset", type=int, default=0,
                        help="从文件该偏移后开始解密 (默认 0)")
    parser.add_argument("--footer", type=int, default=0,
                        help="文件末尾元数据块大小, 解密时剥离 (默认 0; 可用 0x2c8=712)")
    parser.add_argument("--out", "-o", help="输出文件路径 (默认写入 <sgd_file>.dec)")
    args = parser.parse_args()

    key_source = parse_hex_key_source(args.key_source) if args.key_source else DEFAULT_KEY_SOURCE
    key = derive_key(key_source)

    with open(args.sgd_file, "rb") as f:
        blob = f.read()

    if args.offset < 0 or args.offset > len(blob):
        sys.exit(f"--offset 越界: 文件大小 {len(blob)} 字节")
    if args.footer < 0 or args.footer > len(blob) - args.offset:
        sys.exit(f"--footer 越界: 文件大小 {len(blob)} 字节")

    head = blob[:args.offset]
    tail = blob[len(blob) - args.footer:] if args.footer else b""
    cipher = blob[args.offset:len(blob) - args.footer] if args.footer else blob[args.offset:]
    plain = rc4_crypt(cipher, key)

    out_path = args.out or (args.sgd_file + ".dec")
    with open(out_path, "wb") as f:
        f.write(head)
        f.write(plain)
        f.write(tail)

    print(f"key_source = {key_source.hex()}")
    print(f"rc4_key    = {key.hex()}")
    print(f"解密完成: {out_path} (解密 {len(cipher)} 字节)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
