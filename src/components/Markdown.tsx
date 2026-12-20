import type { ReactNode } from "react";

/**
 * Lightweight, safe React Markdown renderer (zero dangerouslySetInnerHTML).
 * Supports ATX headings (#..###), unordered/ordered lists, fenced code blocks,
 * paragraphs, inline bold (**), italic (*), inline code (`), and https:// links.
 */
export function Markdown({
  text,
  className = "",
}: {
  text: string;
  className?: string;
}) {
  const blocks = parseBlocks(text);
  if (blocks.length === 0) return null;

  return (
    <div className={`flex flex-col gap-2 text-[12px] leading-relaxed ${className}`}>
      {blocks.map((block, idx) => {
        const key = `${block.kind}-${idx}`;
        switch (block.kind) {
          case "heading": {
            const cls =
              block.level === 1
                ? "text-[14px] font-semibold mt-1"
                : block.level === 2
                  ? "text-[13px] font-semibold mt-0.5"
                  : "text-[12px] font-semibold uppercase tracking-[0.04em]";
            return (
              <div
                key={key}
                className={cls}
                style={{ color: "var(--text-1)" }}
              >
                {renderInline(block.text, key)}
              </div>
            );
          }
          case "ul":
            return (
              <ul key={key} className="m-0 flex flex-col gap-1 pl-4 list-disc">
                {block.items.map((item, i) => (
                  <li
                    key={`${key}-li-${i}`}
                    style={{ color: "var(--text-2)" }}
                  >
                    {renderInline(item, `${key}-li-${i}`)}
                  </li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol key={key} className="m-0 flex flex-col gap-1 pl-4 list-decimal">
                {block.items.map((item, i) => (
                  <li
                    key={`${key}-li-${i}`}
                    style={{ color: "var(--text-2)" }}
                  >
                    {renderInline(item, `${key}-li-${i}`)}
                  </li>
                ))}
              </ol>
            );
          case "code":
            return (
              <pre
                key={key}
                className="m-0 overflow-x-auto rounded-[8px] px-2.5 py-2 font-mono text-[11px] scroll-thin select-text"
                style={{
                  background: "var(--input)",
                  color: "var(--text-1)",
                  border: "1px solid var(--glass-border)",
                }}
              >
                <code>{block.code}</code>
              </pre>
            );
          case "hr":
            return <div key={key} className="divider my-0.5" />;
          case "p":
          default:
            return (
              <p key={key} className="m-0" style={{ color: "var(--text-2)" }}>
                {renderInline(block.text, key)}
              </p>
            );
        }
      })}
    </div>
  );
}

type Block =
  | { kind: "heading"; level: 1 | 2 | 3; text: string }
  | { kind: "ul"; items: string[] }
  | { kind: "ol"; items: string[] }
  | { kind: "code"; code: string }
  | { kind: "hr" }
  | { kind: "p"; text: string };

function parseBlocks(raw: string): Block[] {
  const lines = raw.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ kind: "code", code: codeLines.join("\n") });
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ kind: "hr" });
      i += 1;
      continue;
    }

    // ATX heading
    const headingMatch = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed);
    if (headingMatch) {
      const level = Math.min(3, headingMatch[1].length) as 1 | 2 | 3;
      blocks.push({ kind: "heading", level, text: headingMatch[2] });
      i += 1;
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length) {
        const cur = lines[i].trim();
        const m = /^[-*+]\s+(.+)$/.exec(cur);
        if (!m) break;
        items.push(m[1]);
        i += 1;
      }
      blocks.push({ kind: "ul", items });
      continue;
    }

    // Ordered list
    if (/^\d+[.)]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length) {
        const cur = lines[i].trim();
        const m = /^\d+[.)]\s+(.+)$/.exec(cur);
        if (!m) break;
        items.push(m[1]);
        i += 1;
      }
      blocks.push({ kind: "ol", items });
      continue;
    }

    // Paragraph (coalesce consecutive plain lines)
    const para: string[] = [];
    while (i < lines.length) {
      const cur = lines[i].trim();
      if (
        !cur ||
        cur.startsWith("```") ||
        /^(#{1,6})\s+/.test(cur) ||
        /^[-*+]\s+/.test(cur) ||
        /^\d+[.)]\s+/.test(cur) ||
        /^(-{3,}|\*{3,}|_{3,})$/.test(cur)
      ) {
        break;
      }
      para.push(cur);
      i += 1;
    }
    if (para.length > 0) {
      blocks.push({ kind: "p", text: para.join(" ") });
    }
  }

  return blocks;
}

const INLINE_RE =
  /`([^`]+)`|\*\*([^*\n]+)\*\*|__([^_\n]+)__|\*([^*\n]+)\*|_([^_\n]+)_|\[([^\]]+)\]\(([^)\s]+)\)/g;

function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  let lastIndex = 0;
  let tokenIdx = 0;
  INLINE_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = INLINE_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      out.push(text.slice(lastIndex, match.index));
    }
    const key = `${keyPrefix}-t-${tokenIdx++}`;
    if (match[1] !== undefined) {
      out.push(
        <code
          key={key}
          className="rounded-[5px] px-1 py-[1px] font-mono text-[11px] select-text"
          style={{
            background: "var(--input)",
            color: "var(--text-1)",
            border: "1px solid var(--glass-border)",
          }}
        >
          {match[1]}
        </code>,
      );
    } else if (match[2] !== undefined || match[3] !== undefined) {
      out.push(
        <strong key={key} style={{ color: "var(--text-1)", fontWeight: 600 }}>
          {match[2] ?? match[3]}
        </strong>,
      );
    } else if (match[4] !== undefined || match[5] !== undefined) {
      out.push(<em key={key}>{match[4] ?? match[5]}</em>);
    } else if (match[6] !== undefined && match[7] !== undefined) {
      const label = match[6];
      const href = match[7].trim();
      if (/^https:\/\//i.test(href)) {
        out.push(
          <a
            key={key}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="underline decoration-dotted hover:opacity-85"
            style={{ color: "var(--accent)" }}
            title={href}
          >
            {label}
          </a>,
        );
      } else {
        out.push(<span key={key}>{label}</span>);
      }
    }
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    out.push(text.slice(lastIndex));
  }
  return out;
}
