import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ReactMarkdown from "react-markdown";

import normalizeAiMessageMarkdown from "../src/aiMessageMarkdown.js";

function renderMarkdown(markdown) {
  return renderToStaticMarkup(
    React.createElement(
      ReactMarkdown,
      { remarkPlugins: [normalizeAiMessageMarkdown] },
      markdown,
    ),
  );
}

test("decodes escaped entities and restores spaces after inline formatting", () => {
  const markdown =
    "&#x54;he **phishing**is a cyber attack. **SPF**(Sender Policy Framework) helps verify email senders.";

  assert.equal(
    renderMarkdown(markdown),
    "<p>The <strong>phishing</strong> is a cyber attack. <strong>SPF</strong> (Sender Policy Framework) helps verify email senders.</p>",
  );
});

test("normalizes spacing after bold, italic, and inline code", () => {
  assert.equal(
    renderMarkdown("**Bold**word *italic*word `code`(example)"),
    "<p><strong>Bold</strong> word <em>italic</em> word <code>code</code> (example)</p>",
  );
});

test("renders headings, lists, paragraphs, and fenced code blocks", () => {
  const html = renderMarkdown(
    "# Summary\n\nIntro paragraph.\n\n- First\n- Second\n\n1. One\n2. Two\n\n```js\nconst answer = 42;\n```",
  );

  assert.match(html, /<h1>Summary<\/h1>/);
  assert.match(html, /<p>Intro paragraph\.<\/p>/);
  assert.match(html, /<ul>[\s\S]*<li>First<\/li>[\s\S]*<li>Second<\/li>[\s\S]*<\/ul>/);
  assert.match(html, /<ol>[\s\S]*<li>One<\/li>[\s\S]*<li>Two<\/li>[\s\S]*<\/ol>/);
  assert.match(html, /<pre><code class="language-js">const answer = 42;\n<\/code><\/pre>/);
});

test("keeps raw HTML disabled while decoding text entities", () => {
  const html = renderMarkdown("&amp;#x48;ighly safe text. <img src=x onerror=alert(1)>");

  assert.equal(html, "<p>Highly safe text. &lt;img src=x onerror=alert(1)&gt;</p>");
  assert.doesNotMatch(html, /<img\b/i);
});
