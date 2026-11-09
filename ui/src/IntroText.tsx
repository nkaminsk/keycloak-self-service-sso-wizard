import type { ReactNode } from "react";

const HTTPS_URL = /https:\/\/[^\s<>"']+/g;

/** Trailing sentence punctuation stays text: "see https://x.example/help." links to .../help. */
function splitTrailing(url: string): [string, string] {
  const match = /[.,;:!?)]+$/.exec(url);
  return match ? [url.slice(0, match.index), match[0]] : [url, ""];
}

function linkify(line: string, key: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let last = 0;
  for (const match of line.matchAll(HTTPS_URL)) {
    const [url, trailing] = splitTrailing(match[0]);
    const start = match.index ?? 0;
    nodes.push(line.slice(last, start));
    nodes.push(<a key={`${key}-${start}`} href={url} target="_blank" rel="noopener noreferrer">{url}</a>);
    nodes.push(trailing);
    last = start + match[0].length;
  }
  nodes.push(line.slice(last));
  return nodes;
}

/**
 * The profile's introduction, rendered as text: blank lines start paragraphs, single line breaks are kept, and only
 * https addresses become links. Nothing in it is ever interpreted as HTML.
 */
export function IntroText({ text }: { text?: string | null }) {
  if (!text?.trim()) return null;
  return (
    <div className="sso-introduction">
      {text.split(/\n\s*\n/).map((paragraph, index) => (
        <p key={index}>
          {paragraph.split("\n").flatMap((line, lineIndex) => [
            ...(lineIndex ? [<br key={`br-${lineIndex}`} />] : []),
            ...linkify(line, `${index}-${lineIndex}`),
          ])}
        </p>
      ))}
    </div>
  );
}
