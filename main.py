"""Run-length encoder CLI: reads <in_dir>/*.in, writes <out_dir>/<stem>.out (RLE format)."""

import gc
import os

gc.disable()

AZ = b'abcdefghijklmnopqrstuvwxyz'
LOW_128 = bytes(range(128))
HI_TO_AZ = LOW_128 + LOW_128
TAG_TO_FF = b'\x00' * 128 + b'\xff' * 128
KOGGE_TRANS = LOW_128 + b'123456789\x80' + b'\xff' * 118
BIG_MARK = b'\x00' * 138 + b'\xff' * 118
SMALL_BIG = (
    b'', b'', b'', b'', b'', b'', b'', b'', b'', b'',
    b'11', b'12', b'13', b'14', b'15', b'16',
)
CHUNK_SIZE = 16384


def encode_rle(data: bytes) -> bytes | bytearray:
    b = data.rstrip(b'\r\n')
    n = len(b)
    if n <= 1:
        return b + b'1' if n else b''

    b0 = b[0]
    if b0 == b[1] and b0 == b[n >> 1] and b0 == b[-1] and b.count(b0) == n:
        return b[:1] + str(n).encode('ascii')

    from_bytes = int.from_bytes
    hi_to_az = HI_TO_AZ
    az = AZ
    kogge_trans = KOGGE_TRANS
    low_128 = LOW_128
    tag_to_ff = TAG_TO_FF
    big_mark = BIG_MARK
    small_big = SMALL_BIG
    big_counts: list[bytes] = []
    append_big = big_counts.append
    cs = CHUNK_SIZE

    if n <= cs:
        x = from_bytes(b, 'little')
        m7f = from_bytes(b'\x7f' * n, 'little')
        m80 = ((1 << (8 * n)) - 1) ^ m7f
        nz = ((x ^ (x >> 8)) + m7f) & m80
        if nz == m80:
            out = bytearray(b'\x001') * n
            out[0::2] = b
            return out
        t = (x | nz).to_bytes(n, 'little')
        chars = t.translate(hi_to_az, az)
        inv = m80 ^ nz
        v = inv >> 7
        p = inv - v
        v += (v << 8) & p
        p &= p << 8
        has_ge9 = 0
        if p:
            v += (v << 16) & p
            p &= p << 16
            if p:
                v += (v << 32) & p
                p &= p << 32
                if p:
                    has_ge9 = 1
                    v += (v << 64) & p
        dig_raw = ((v << 8) | nz).to_bytes(n + 1, 'little')
        digits = dig_raw.translate(kogge_trans, low_128)
        if has_ge9 and b'\xff' in digits:
            bmarks = dig_raw.translate(big_mark)
            marks = None
            pos = 0
            bfind = bmarks.find
            while True:
                k = bfind(b'\xff', pos)
                if k < 0:
                    break
                dv = dig_raw[k]
                if dv < 144:
                    append_big(small_big[dv - 128])
                else:
                    if marks is None:
                        marks = t.translate(tag_to_ff)
                    append_big(str(k - marks.rfind(b'\xff', 0, k)).encode('ascii'))
                pos = k + 1
    else:
        mv = memoryview(b)
        m7f_c = from_bytes(b'\x7f' * cs, 'little')
        m80_c = ((1 << (8 * cs)) - 1) ^ m7f_c
        chars_list: list[bytes] = []
        dig_list: list[bytes] = []
        append_ch = chars_list.append
        append_dg = dig_list.append
        all_ones = True
        carry = 0
        ones_chunk = None
        i = 0
        cs1 = cs + 1

        while i < n:
            is_final = i + cs >= n
            if is_final:
                clen = n - i
                x = from_bytes(mv[i:], 'little')
                shift = 8 * (cs - clen)
                m7f = m7f_c >> shift
                m80 = m80_c >> shift
                t_len = clen
            else:
                clen = cs
                x = from_bytes(mv[i:i + cs1], 'little')
                m7f = m7f_c
                m80 = m80_c
                t_len = cs1

            nz = ((x ^ (x >> 8)) + m7f) & m80
            if nz == m80:
                if is_final and all_ones:
                    out = bytearray(b'\x001') * n
                    out[0::2] = b
                    return out
                if not all_ones:
                    append_ch(b[i:i + clen])
                    if carry:
                        fl = carry + 1
                        if fl <= 9:
                            append_dg(bytes([48 + fl]))
                        elif fl == 10:
                            append_dg(b'\x80')
                        else:
                            append_dg(b'\xff')
                            append_big(str(fl).encode('ascii'))
                        if clen > 1:
                            append_dg(b'1' * (clen - 1))
                        carry = 0
                    elif not is_final:
                        if ones_chunk is None:
                            ones_chunk = b'1' * cs
                        append_dg(ones_chunk)
                    else:
                        append_dg(b'1' * clen)
            elif nz == 0:
                if all_ones:
                    all_ones = False
                    if i:
                        append_ch(b[:i])
                        append_dg(b'1' * i)
                carry += clen
            else:
                if all_ones:
                    all_ones = False
                    if i:
                        append_ch(b[:i])
                        append_dg(b'1' * i)
                t = (x | nz).to_bytes(t_len, 'little')
                chars = t.translate(hi_to_az, az)
                append_ch(chars)

                inv = m80 ^ nz
                v = inv >> 7
                p = inv - v
                v += (v << 8) & p
                p &= p << 8
                has_ge9 = 0
                if p:
                    v += (v << 16) & p
                    p &= p << 16
                    if p:
                        v += (v << 32) & p
                        p &= p << 32
                        if p:
                            has_ge9 = 1
                            v += (v << 64) & p

                dig_raw = ((v << 8) | nz).to_bytes(clen + 1, 'little')
                dg = dig_raw.translate(kogge_trans, low_128)
                marks = None
                if is_final:
                    new_carry = 0
                else:
                    last_v = dig_raw[clen]
                    if last_v < 16:
                        new_carry = last_v
                    else:
                        marks = t.translate(tag_to_ff)
                        new_carry = clen - 1 - marks.rfind(b'\xff')

                if carry:
                    first_val = dg[0]
                    if first_val != 255:
                        first_in = 10 if first_val == 128 else first_val - 48
                    else:
                        if marks is None:
                            marks = t.translate(tag_to_ff)
                        first_in = marks.find(b'\xff') + 1
                    tf = carry + first_in
                    if tf <= 9:
                        fd = bytes([48 + tf])
                    elif tf == 10:
                        fd = b'\x80'
                    else:
                        fd = b'\xff'
                        append_big(str(tf).encode('ascii'))
                    dg_tail = dg[1:]
                    dg = fd + dg_tail
                    if has_ge9 and b'\xff' in dg_tail:
                        bmarks = dig_raw.translate(big_mark)
                        pos = first_in
                        bfind = bmarks.find
                        while True:
                            k = bfind(b'\xff', pos)
                            if k < 0:
                                break
                            dv = dig_raw[k]
                            if dv < 144:
                                append_big(small_big[dv - 128])
                            else:
                                if marks is None:
                                    marks = t.translate(tag_to_ff)
                                append_big(str(k - marks.rfind(b'\xff', 0, k)).encode('ascii'))
                            pos = k + 1
                elif has_ge9 and b'\xff' in dg:
                    bmarks = dig_raw.translate(big_mark)
                    pos = 0
                    bfind = bmarks.find
                    while True:
                        k = bfind(b'\xff', pos)
                        if k < 0:
                            break
                        dv = dig_raw[k]
                        if dv < 144:
                            append_big(small_big[dv - 128])
                        else:
                            if marks is None:
                                marks = t.translate(tag_to_ff)
                            append_big(str(k - marks.rfind(b'\xff', 0, k)).encode('ascii'))
                        pos = k + 1

                append_dg(dg)
                carry = new_carry
            i += cs

        chars = b''.join(chars_list)
        digits = b''.join(dig_list)

    out = bytearray(2 * len(chars))
    out[0::2] = chars
    out[1::2] = digits
    has_10 = b'\x80' in digits
    if not has_10 and not big_counts:
        return out
    res = bytes(out)
    if has_10:
        res = res.replace(b'\x80', b'10')
    if not big_counts:
        return res
    sp = res.split(b'\xff')
    merged: list[bytes] = [b''] * (len(sp) + len(big_counts))
    merged[0::2] = sp
    merged[1::2] = big_counts
    return b''.join(merged)


def main() -> None:
    env = os.environ
    in_dir = env.get('MAKEFUN_INPUT_DIR', '/input')
    out_dir = env.get('MAKEFUN_OUTPUT_DIR', '/output')

    in_name = ''
    for name in os.listdir(in_dir):
        if name.endswith('.in'):
            in_name = name
            break

    o_bin = getattr(os, 'O_BINARY', 0)
    in_fd = os.open(f'{in_dir}/{in_name}', os.O_RDONLY | o_bin)
    try:
        st_size = os.fstat(in_fd).st_size
        data = os.read(in_fd, st_size or 65536)
        if len(data) < st_size:
            chunks = [data]
            rem = st_size - len(data)
            while rem > 0:
                more = os.read(in_fd, rem)
                if not more:
                    break
                chunks.append(more)
                rem -= len(more)
            data = b''.join(chunks)
    finally:
        os.close(in_fd)

    result = encode_rle(data)

    out_path = f'{out_dir}/{in_name[:-3]}.out'
    out_fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | o_bin, 0o644)
    try:
        view = memoryview(result)
        written = 0
        total = len(view)
        while written < total:
            written += os.write(out_fd, view[written:])
    finally:
        os.close(out_fd)


if __name__ == '__main__':
    main()
