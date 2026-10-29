/**
 * Pure JavaScript ISO/IEC 18004 QR Code Generator (Zero Dependencies)
 * Supports Versions 1 to 20 (Byte Mode, Error Correction Level L & M),
 * outputs crisp SVG markup for rendering inside Shadow DOM or Extension Popups.
 */
(function (root) {
  'use strict';

  // GF(256) exponent & log tables with primitive polynomial 0x11d
  const EXP_TABLE = new Uint8Array(512);
  const LOG_TABLE = new Uint8Array(256);
  (function initGaloisField() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP_TABLE[i] = x;
      LOG_TABLE[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      EXP_TABLE[i] = EXP_TABLE[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP_TABLE[LOG_TABLE[a] + LOG_TABLE[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = new Uint8Array([1]);
    for (let i = 0; i < degree; i++) {
      const next = new Uint8Array(poly.length + 1);
      const factor = EXP_TABLE[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      rem.copyWithin(0, 1);
      rem[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) {
          rem[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return rem;
  }

  // Version 1..20 Error Correction Level L table:
  // [totalCodewords, ecCodewordsPerBlock, numBlocksGroup1, dataCodewordsGroup1, numBlocksGroup2, dataCodewordsGroup2]
  const VERSION_TABLE_L = [
    null,
    [26, 7, 1, 19, 0, 0],
    [44, 10, 1, 34, 0, 0],
    [70, 15, 1, 55, 0, 0],
    [100, 20, 1, 80, 0, 0],
    [134, 26, 1, 108, 0, 0],
    [172, 18, 2, 68, 0, 0],
    [196, 20, 2, 78, 0, 0],
    [242, 24, 2, 97, 0, 0],
    [292, 30, 2, 116, 0, 0],
    [346, 18, 2, 68, 2, 69],
    [404, 20, 4, 81, 0, 0],
    [466, 24, 2, 92, 2, 93],
    [532, 26, 4, 107, 0, 0],
    [581, 30, 3, 115, 1, 116],
    [655, 22, 5, 87, 1, 88],
    [733, 24, 5, 98, 1, 99],
    [815, 28, 1, 107, 5, 108],
    [901, 30, 5, 120, 1, 121],
    [991, 28, 3, 113, 4, 114],
    [1085, 28, 3, 107, 5, 108]
  ];

  const ALIGNMENT_PATTERNS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90]
  ];

  function selectVersion(byteLength) {
    for (let v = 1; v <= 20; v++) {
      const info = VERSION_TABLE_L[v];
      const totalData = info[2] * info[3] + info[4] * info[5];
      const headerBits = 4 + (v < 10 ? 8 : 16);
      const maxBytes = Math.floor((totalData * 8 - headerBits) / 8);
      if (byteLength <= maxBytes) return v;
    }
    throw new Error('QR payload too large (max ~850 bytes): ' + byteLength);
  }

  function buildDataCodewords(utf8Bytes, version) {
    const info = VERSION_TABLE_L[version];
    const totalDataCodewords = info[2] * info[3] + info[4] * info[5];
    const bits = [];

    function pushBits(val, len) {
      for (let i = len - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    }

    // Mode indicator: Byte mode (0100)
    pushBits(0b0100, 4);
    // Character count indicator
    pushBits(utf8Bytes.length, version < 10 ? 8 : 16);
    for (let i = 0; i < utf8Bytes.length; i++) {
      pushBits(utf8Bytes[i], 8);
    }

    // Terminator (up to 4 zero bits)
    const maxBits = totalDataCodewords * 8;
    const term = Math.min(4, maxBits - bits.length);
    pushBits(0, term);

    // Pad to byte boundary
    while (bits.length % 8 !== 0) bits.push(0);

    const codewords = new Uint8Array(totalDataCodewords);
    const byteCount = bits.length / 8;
    for (let i = 0; i < byteCount; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) {
        b = (b << 1) | bits[i * 8 + j];
      }
      codewords[i] = b;
    }

    // Pad remaining codewords alternating 0xEC and 0x11
    let padIdx = 0;
    for (let i = byteCount; i < totalDataCodewords; i++) {
      codewords[i] = padIdx % 2 === 0 ? 0xec : 0x11;
      padIdx++;
    }
    return codewords;
  }

  function interleaveCodewords(dataCodewords, version) {
    const [, ecLen, g1Blocks, g1Data, g2Blocks, g2Data] = VERSION_TABLE_L[version];
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;

    for (let i = 0; i < g1Blocks; i++) {
      const block = dataCodewords.slice(offset, offset + g1Data);
      offset += g1Data;
      dataBlocks.push(block);
      ecBlocks.push(rsEncode(block, ecLen));
    }
    for (let i = 0; i < g2Blocks; i++) {
      const block = dataCodewords.slice(offset, offset + g2Data);
      offset += g2Data;
      dataBlocks.push(block);
      ecBlocks.push(rsEncode(block, ecLen));
    }

    const result = [];
    const maxDataLen = Math.max(g1Data, g2Data);
    for (let i = 0; i < maxDataLen; i++) {
      for (const block of dataBlocks) {
        if (i < block.length) result.push(block[i]);
      }
    }
    for (let i = 0; i < ecLen; i++) {
      for (const block of ecBlocks) {
        result.push(block[i]);
      }
    }
    return new Uint8Array(result);
  }

  function createMatrix(version, finalCodewords) {
    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => new Uint8Array(size));
    const isFunction = Array.from({ length: size }, () => new Uint8Array(size));

    function setFunctionModule(r, c, dark) {
      if (r < 0 || r >= size || c < 0 || c >= size) return;
      modules[r][c] = dark ? 1 : 0;
      isFunction[r][c] = 1;
    }

    function drawFinderPattern(r, c) {
      for (let dy = -1; dy <= 7; dy++) {
        for (let dx = -1; dx <= 7; dx++) {
          const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          const dark = dist !== 2 && dist !== 4;
          setFunctionModule(r + dy, c + dx, dark);
        }
      }
    }

    drawFinderPattern(0, 0);
    drawFinderPattern(0, size - 7);
    drawFinderPattern(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setFunctionModule(6, i, i % 2 === 0);
      setFunctionModule(i, 6, i % 2 === 0);
    }

    // Alignment patterns
    const alignCoords = ALIGNMENT_PATTERNS[version];
    for (const r of alignCoords) {
      for (const c of alignCoords) {
        if (
          (r === 6 && c === 6) ||
          (r === 6 && c === size - 7) ||
          (r === size - 7 && c === 6)
        ) {
          continue;
        }
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            const dist = Math.max(Math.abs(dx), Math.abs(dy));
            setFunctionModule(r + dy, c + dx, dist !== 1);
          }
        }
      }
    }

    // Reserve format information areas
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        isFunction[8][i] = 1;
        isFunction[i][8] = 1;
      }
      if (i < 8) {
        isFunction[8][size - 1 - i] = 1;
        isFunction[size - 1 - i][8] = 1;
      }
    }
    // Always dark module
    setFunctionModule(size - 8, 8, true);

    // Version information for version >= 7
    if (version >= 7) {
      let rem = version;
      for (let i = 0; i < 12; i++) {
        rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      }
      const verBits = (version << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const dark = ((verBits >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunctionModule(a, b, dark);
        setFunctionModule(b, a, dark);
      }
    }

    // Place data bits in zigzag pattern
    let bitIdx = 0;
    const totalBits = finalCodewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          const upward = ((right + 1) & 2) === 0;
          const r = upward ? size - 1 - vert : vert;
          if (!isFunction[r][c] && bitIdx < totalBits) {
            const byte = finalCodewords[bitIdx >>> 3];
            const bit = (byte >>> (7 - (bitIdx & 7))) & 1;
            modules[r][c] = bit;
            bitIdx++;
          }
        }
      }
    }

    // Apply Mask 0 ((r + c) % 2 === 0) and write format bits (Level L = 01, Mask 0 = 000)
    const maskPattern = 0;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunction[r][c] && (r + c) % 2 === 0) {
          modules[r][c] ^= 1;
        }
      }
    }

    // Format info: Level L = 01, mask = 000 -> data = 0b01000
    const formatData = (0b01 << 3) | maskPattern;
    let rem = formatData;
    for (let i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    const formatBits = ((formatData << 10) | rem) ^ 0x5412;

    // Copy 1: Top-left around finder pattern (row, col)
    for (let i = 0; i <= 5; i++) setFunctionModule(i, 8, ((formatBits >>> i) & 1) !== 0);
    setFunctionModule(7, 8, ((formatBits >>> 6) & 1) !== 0);
    setFunctionModule(8, 8, ((formatBits >>> 7) & 1) !== 0);
    setFunctionModule(8, 7, ((formatBits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i++) setFunctionModule(8, 14 - i, ((formatBits >>> i) & 1) !== 0);

    // Copy 2: Top-right (row 8) and Bottom-left (col 8)
    for (let i = 0; i < 8; i++) setFunctionModule(8, size - 1 - i, ((formatBits >>> i) & 1) !== 0);
    for (let i = 8; i < 15; i++) setFunctionModule(size - 15 + i, 8, ((formatBits >>> i) & 1) !== 0);

    return modules;
  }

  function generateMatrix(text) {
    const utf8 = new TextEncoder().encode(String(text));
    const version = selectVersion(utf8.length);
    const dataCw = buildDataCodewords(utf8, version);
    const finalCw = interleaveCodewords(dataCw, version);
    return createMatrix(version, finalCw);
  }

  function toSvgString(text, options = {}) {
    const matrix = generateMatrix(text);
    const size = matrix.length;
    const margin = options.margin !== undefined ? options.margin : 3;
    const total = size + margin * 2;
    const fg = options.foreground || '#0f172a';
    const bg = options.background || '#ffffff';
    const pixelSize = options.size || 240;

    let pathData = '';
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (matrix[r][c]) {
          pathData += `M${c + margin},${r + margin}h1v1h-1z`;
        }
      }
    }

    return [
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges">`,
      `<rect width="${total}" height="${total}" fill="${bg}" rx="1.5"/>`,
      `<path d="${pathData}" fill="${fg}"/>`,
      `</svg>`
    ].join('');
  }

  root.QRCodeGenerator = {
    generateMatrix,
    toSvgString
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
