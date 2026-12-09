import { describe, expect, it } from "vitest";

import { encodeQr, qrPath, type QrMatrix } from "./qr";

const uri =
  "otpauth://totp/Konklav:alice%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Konklav&algorithm=SHA1&digits=6&period=30";

const finderAt = (m: QrMatrix, x0: number, y0: number) => {
  for (let dy = 0; dy < 7; dy++) {
    for (let dx = 0; dx < 7; dx++) {
      const ring = Math.min(dx, dy, 6 - dx, 6 - dy);
      if (m[y0 + dy]![x0 + dx] !== (ring !== 1)) return false;
    }
  }
  return true;
};

/** Reads the format bits beside the top-left finder and removes their mask. */
const formatBits = (m: QrMatrix) => {
  const bits = [0, 1, 2, 3, 4, 5, 7, 8].map((y) => m[y]![8]!).concat([7, 5, 4, 3, 2, 1, 0].map((x) => m[8]![x]!));
  return bits.reduce((value, dark, i) => value | (+dark << i), 0) ^ 0x5412;
};

describe("encodeQr", () => {
  it("uses the smallest version the text fits", () => {
    expect(encodeQr("hi")).toHaveLength(21);
    expect(encodeQr(uri)).toHaveLength(8 * 4 + 17);
    expect(encodeQr("z".repeat(1200))).toHaveLength(29 * 4 + 17);
  });

  it("draws the finder and timing patterns and the dark module", () => {
    const m = encodeQr(uri);
    const size = m.length;
    expect(finderAt(m, 0, 0)).toBe(true);
    expect(finderAt(m, size - 7, 0)).toBe(true);
    expect(finderAt(m, 0, size - 7)).toBe(true);
    for (let i = 8; i < size - 8; i++) {
      expect(m[6]![i]).toBe(i % 2 === 0);
      expect(m[i]![6]).toBe(i % 2 === 0);
    }
    expect(m[size - 8]![8]).toBe(true);
  });

  it("marks error correction level M", () => {
    expect(formatBits(encodeQr(uri)) >>> 13).toBe(0b00);
  });

  it("refuses text too long for any version", () => {
    expect(() => encodeQr("z".repeat(3000))).toThrow();
  });
});

describe("qrPath", () => {
  it("draws one square per dark module, inside the quiet zone", () => {
    expect(
      qrPath(
        [
          [true, false],
          [false, true],
        ],
        4,
      ),
    ).toBe("M4 4h1v1h-1zM5 5h1v1h-1z");
  });
});
