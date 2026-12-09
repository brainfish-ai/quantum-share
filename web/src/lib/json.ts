import type { Line, Token } from './shell';

/**
 * Highlights JSON config snippets for the code blocks, using the shell token classes: keys as
 * variables, string values as strings, numbers and literals as flags. No line gets a prompt.
 */
export function tokenizeJson(code: string): Line[] {
  return code.split('\n').map((line) => {
    const tokens: Token[] = [];
    const re = /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?|true|false|null)\b/g;
    let last = 0;
    for (let m = re.exec(line); m; m = re.exec(line)) {
      if (m.index > last) tokens.push({ kind: 'text', text: line.slice(last, m.index) });
      if (m[1]) {
        tokens.push({ kind: m[2] ? 'variable' : 'string', text: m[1] });
        if (m[2]) tokens.push({ kind: 'text', text: m[2] });
      } else {
        tokens.push({ kind: 'flag', text: m[3] });
      }
      last = re.lastIndex;
    }
    if (last < line.length) tokens.push({ kind: 'text', text: line.slice(last) });
    return { prompt: false, tokens };
  });
}
