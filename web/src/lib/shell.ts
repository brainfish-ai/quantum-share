/**
 * A small shell highlighter for the command examples: enough for commands, flags, strings,
 * variables, operators and comments. It isn't a shell parser.
 */

export type TokenKind = 'command' | 'flag' | 'string' | 'variable' | 'operator' | 'comment' | 'text';

export interface Token {
  kind: TokenKind;
  text: string;
}

export interface Line {
  /** Whether the line starts a command, so it gets a prompt. */
  prompt: boolean;
  tokens: Token[];
}

const OPERATORS = ['&&', '||', '|', ';', '>>', '>', '<', '\\'];
const VARIABLE = /^\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9#?@*$!-])/;
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** Splits a double-quoted string into string and variable parts. */
function quoted(s: string): Token[] {
  const out: Token[] = [];
  let buf = '';
  for (let i = 0; i < s.length; ) {
    const v = s[i] === '$' && s[i - 1] !== '\\' ? VARIABLE.exec(s.slice(i)) : null;
    if (v) {
      if (buf) out.push({ kind: 'string', text: buf });
      out.push({ kind: 'variable', text: v[0] });
      buf = '';
      i += v[0].length;
    } else {
      buf += s[i++];
    }
  }
  if (buf) out.push({ kind: 'string', text: buf });
  return out;
}

function tokenizeLine(line: string, continued: boolean): Line {
  const tokens: Token[] = [];
  const push = (kind: TokenKind, text: string) => {
    const last = tokens[tokens.length - 1];
    if (last && last.kind === kind && kind === 'text') last.text += text;
    else tokens.push({ kind, text });
  };
  // At the start of a command, the next word is the command name.
  let expectCommand = !continued;
  let i = 0;
  while (i < line.length) {
    const rest = line.slice(i);
    const ch = line[i];
    if (/\s/.test(ch)) {
      const ws = /^\s+/.exec(rest)![0];
      push('text', ws);
      i += ws.length;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      push('comment', rest);
      break;
    }
    const op = OPERATORS.find((o) => rest.startsWith(o));
    if (op) {
      push('operator', op);
      i += op.length;
      if (op !== '\\' && op !== '>' && op !== '>>' && op !== '<') expectCommand = true;
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < line.length && (line[j] !== ch || (ch === '"' && line[j - 1] === '\\'))) j++;
      const s = line.slice(i, j + 1);
      if (ch === '"') for (const t of quoted(s)) push(t.kind, t.text);
      else push('string', s);
      i = j + 1;
      expectCommand = false;
      continue;
    }
    if (rest.startsWith('$(')) {
      // Command substitution: highlight what's inside as its own command.
      let depth = 0;
      let j = i + 1;
      for (; j < line.length; j++) {
        if (line[j] === '(') depth++;
        else if (line[j] === ')' && --depth === 0) break;
      }
      push('operator', '$(');
      for (const t of tokenizeLine(line.slice(i + 2, j), false).tokens) push(t.kind, t.text);
      if (j < line.length) push('operator', ')');
      i = j + 1;
      expectCommand = false;
      continue;
    }
    const v = ch === '$' ? VARIABLE.exec(rest) : null;
    if (v) {
      push('variable', v[0]);
      i += v[0].length;
      expectCommand = false;
      continue;
    }
    // A bare word: up to whitespace, a quote, a variable or an operator.
    let j = i;
    while (j < line.length && !/[\s"'$|;&<>]/.test(line[j]) && !(line[j] === '\\' && j + 1 === line.length)) j++;
    if (j === i) j = i + 1;
    const word = line.slice(i, j);
    if (expectCommand && ASSIGNMENT.test(word)) {
      const name = ASSIGNMENT.exec(word)![0];
      push('variable', name.slice(0, -1));
      push('operator', '=');
      push('text', word.slice(name.length));
    } else if (expectCommand) {
      push('command', word);
      expectCommand = word === 'sudo';
    } else if (/^--?[A-Za-z0-9]/.test(word) && (i === 0 || /\s/.test(line[i - 1]))) {
      push('flag', word);
    } else {
      push('text', word);
    }
    i = j;
  }
  const blank = line.trim() === '';
  const comment = tokens.length > 0 && tokens.every((t) => t.kind === 'comment' || (t.kind === 'text' && !t.text.trim()));
  return { prompt: !continued && !blank && !comment, tokens };
}

export function tokenize(code: string): Line[] {
  const lines: Line[] = [];
  let continued = false;
  for (const raw of code.split('\n')) {
    lines.push(tokenizeLine(raw, continued));
    continued = /\\\s*$/.test(raw.replace(/\s#.*$/, ''));
  }
  return lines;
}
