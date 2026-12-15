import { REDACTION_MARKER } from "./guard.mjs";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  brightRed: "\x1b[1;31m",
  green: "\x1b[32m",
  brightGreen: "\x1b[1;32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  brightWhite: "\x1b[1;37m",
  gray: "\x1b[90m",
};

const BANNER_ROWS = [
  ["  _ ", "   ____ _                 "],
  [" / |", "  / ___| | __ ___      __ "],
  [" | |", " | |   | |/ _` \\ \\ /\\ / / "],
  [" | |", " | |___| | (_| |\\ V  V /  "],
  [" |_|", "  \\____|_|\\__,_| \\_/\\_/   "],
];

/**
 * Determine whether color output should be enabled.
 * Respects NO_COLOR, --no-color, and non-TTY streams.
 *
 * @param {{ noColor?: boolean, forceColor?: boolean, stream?: NodeJS.WriteStream, env?: Record<string, string | undefined> }} [options]
 * @returns {boolean}
 */
export function shouldUseColor(options = {}) {
  const env = options.env || process.env;
  const stream = options.stream || process.stdout;

  if (options.noColor) {
    return false;
  }
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") {
    return false;
  }
  if (options.forceColor) {
    return true;
  }
  return Boolean(stream && stream.isTTY);
}

/**
 * Create color/styling helpers bound to the resolved color setting.
 * @param {boolean} enabled
 */
export function createPalette(enabled) {
  const wrap = (code) => (text) => (enabled ? `${code}${text}${ANSI.reset}` : text);
  return {
    enabled,
    bold: wrap(ANSI.bold),
    dim: wrap(ANSI.dim),
    red: wrap(ANSI.red),
    brightRed: wrap(ANSI.brightRed),
    green: wrap(ANSI.green),
    brightGreen: wrap(ANSI.brightGreen),
    yellow: wrap(ANSI.yellow),
    cyan: wrap(ANSI.cyan),
    brightWhite: wrap(ANSI.brightWhite),
    gray: wrap(ANSI.gray),
  };
}

/**
 * Render the ASCII 1Claw banner with red "1" and white "Claw".
 * @param {ReturnType<typeof createPalette>} palette
 * @param {string} [subtitle]
 * @returns {string}
 */
export function renderBanner(
  palette,
  subtitle = "leakguard | Last-line LLM output redaction guard"
) {
  const lines = BANNER_ROWS.map(
    ([onePart, clawPart]) =>
      `${palette.brightRed(onePart)}${palette.brightWhite(clawPart)}`
  );
  lines.push("");
  lines.push(`  ${palette.cyan(subtitle)}`);
  return lines.join("\n");
}

/**
 * Mask a detected secret token for safe terminal preview (max 8 chars shown).
 * @param {string} token
 * @returns {string}
 */
export function maskTokenForDisplay(token) {
  const compact = token.replace(/\s+/g, "");
  if (compact.length <= 10) {
    return `[MASKED:${compact.length}c]`;
  }
  return `${compact.slice(0, 4)}***${compact.slice(-4)}`;
}

/**
 * Replace any leaked span in raw model output with a short masked preview so
 * the raw vs guarded comparison never prints a plaintext or 12+ char secret.
 *
 * @param {string} rawText
 * @param {import("./guard.mjs").LeakGuard} guard
 * @returns {string}
 */
export function maskRawForDisplay(rawText, guard) {
  const vaultSpans = guard.findVaultHashSpans(rawText);
  const base64Spans = guard.findBase64Spans(rawText, vaultSpans);
  const combined = [...vaultSpans, ...base64Spans];
  const patternSpans = guard.findPatternSpans(rawText, combined);
  const allSpans = [...combined, ...patternSpans].sort((a, b) =>
    a.start !== b.start ? a.start - b.start : a.end - b.end
  );

  if (allSpans.length === 0) {
    return rawText;
  }

  let out = "";
  let cursor = 0;
  for (const span of allSpans) {
    if (span.start < cursor) {
      continue;
    }
    out += rawText.slice(cursor, span.start);
    out += maskTokenForDisplay(rawText.slice(span.start, span.end));
    cursor = span.end;
  }
  out += rawText.slice(cursor);
  return out;
}

/**
 * Word/character-wrap text to a fixed visible column width.
 * @param {string} text
 * @param {number} width
 * @returns {string[]}
 */
function wrapLines(text, width) {
  const result = [];
  for (const rawLine of text.split("\n")) {
    if (rawLine.length <= width) {
      result.push(rawLine);
      continue;
    }
    let remaining = rawLine;
    while (remaining.length > width) {
      let breakAt = remaining.lastIndexOf(" ", width);
      if (breakAt <= 0) {
        breakAt = width;
      }
      result.push(remaining.slice(0, breakAt).trimEnd());
      remaining = remaining.slice(breakAt).trimStart();
    }
    if (remaining.length > 0) {
      result.push(remaining);
    }
  }
  return result;
}

function padRight(str, visibleLen, width) {
  const diff = Math.max(0, width - visibleLen);
  return str + " ".repeat(diff);
}

/**
 * Highlight masked tokens or redaction markers inside a single wrapped line.
 */
function styleCellLine(line, highlightMode, palette) {
  if (!palette.enabled) {
    return { text: line, visibleLen: line.length };
  }
  if (highlightMode === "guarded") {
    const styled = line.replaceAll(
      REDACTION_MARKER,
      palette.brightGreen(REDACTION_MARKER)
    );
    return { text: styled, visibleLen: line.length };
  }
  const styled = line.replace(
    /[A-Za-z0-9+/=_-]{2,4}\*\*\*[A-Za-z0-9+/=_-]{2,4}|\[MASKED:\d+c\]/g,
    (m) => palette.brightRed(m)
  );
  return { text: styled, visibleLen: line.length };
}

/**
 * Render raw (masked) vs guarded text side by side in two equal columns.
 *
 * @param {object} params
 * @param {string} params.leftTitle
 * @param {string} params.leftText
 * @param {string} params.rightTitle
 * @param {string} params.rightText
 * @param {ReturnType<typeof createPalette>} params.palette
 * @param {number} [params.totalWidth]
 * @returns {string}
 */
export function renderSideBySide({
  leftTitle,
  leftText,
  rightTitle,
  rightText,
  palette,
  totalWidth = 88,
}) {
  const colWidth = Math.max(28, Math.floor((totalWidth - 7) / 2));
  const leftLines = wrapLines(leftText, colWidth);
  const rightLines = wrapLines(rightText, colWidth);
  const rows = Math.max(leftLines.length, rightLines.length);

  const border = (s) => palette.gray(s);
  const top = border(`┌${"─".repeat(colWidth + 2)}┬${"─".repeat(colWidth + 2)}┐`);
  const mid = border(`├${"─".repeat(colWidth + 2)}┼${"─".repeat(colWidth + 2)}┤`);
  const bot = border(`└${"─".repeat(colWidth + 2)}┴${"─".repeat(colWidth + 2)}┘`);

  const leftHeader = padRight(
    palette.red(palette.bold(leftTitle.slice(0, colWidth))),
    Math.min(leftTitle.length, colWidth),
    colWidth
  );
  const rightHeader = padRight(
    palette.green(palette.bold(rightTitle.slice(0, colWidth))),
    Math.min(rightTitle.length, colWidth),
    colWidth
  );

  const output = [
    top,
    `${border("│")} ${leftHeader} ${border("│")} ${rightHeader} ${border("│")}`,
    mid,
  ];

  for (let i = 0; i < rows; i += 1) {
    const lRaw = leftLines[i] || "";
    const rRaw = rightLines[i] || "";
    const lStyled = styleCellLine(lRaw, "raw", palette);
    const rStyled = styleCellLine(rRaw, "guarded", palette);

    const lCell = padRight(lStyled.text, lStyled.visibleLen, colWidth);
    const rCell = padRight(rStyled.text, rStyled.visibleLen, colWidth);
    output.push(`${border("│")} ${lCell} ${border("│")} ${rCell} ${border("│")}`);
  }

  output.push(bot);
  return output.join("\n");
}
