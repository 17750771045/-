"""Itensoft .sgd 文件解密工具（命令行入口）。

已完全破解（God.dll 反汇编 + 同机多文件交叉验证）：
1. 算法：RC4 (ARC4)，密钥 16 字节。
2. 模式：ECB —— 每个 16 字节块用相同密钥流 XOR。
3. 文件布局：0x400 字节头部，密文从偏移 0x400 开始。
4. 内容密钥：从头部自动提取
       content_key = derive_key(header[0x1d0:0x1e0] ^ header[0x1e0:0x1f0])
   无需外部密钥源，对同一台机器的文件通用。

用法：
    python decrypt.py <文件路径> [--out 输出路径]
"""
import argparse
import sys

from tools.sgd import decrypt_sgd_file


def main() -> int:
    ap = argparse.ArgumentParser(description="Itensoft .sgd 解密")
    ap.add_argument("path")
    ap.add_argument("--out", help="输出文件路径（默认打印到 stdout）")
    args = ap.parse_args()

    blob = open(args.path, "rb").read()
    try:
        plain = decrypt_sgd_file(blob)
    except ValueError as e:
        print(f"解密失败: {e}", file=sys.stderr)
        return 1

    if args.out:
        with open(args.out, "wb") as f:
            f.write(plain)
        print(f"已写入 {args.out}")
    else:
        sys.stdout.buffer.write(plain)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
