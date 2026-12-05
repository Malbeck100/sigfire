const supportsColor =
  process.stdout.isTTY &&
  !process.env["NO_COLOR"] &&
  process.env["TERM"] !== "dumb";

function wrap(code: string, text: string): string {
  return supportsColor ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export const ansi = {
  bold: (s: string) => wrap("1", s),
  dim: (s: string) => wrap("2", s),
  red: (s: string) => wrap("31", s),
  green: (s: string) => wrap("32", s),
  yellow: (s: string) => wrap("33", s),
  blue: (s: string) => wrap("34", s),
  cyan: (s: string) => wrap("36", s),
};

export function padRight(str: string, width: number): string {
  if (str.length >= width) return str;
  return str + " ".repeat(width - str.length);
}
