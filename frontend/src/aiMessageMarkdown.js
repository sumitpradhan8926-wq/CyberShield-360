import { decodeNamedCharacterReference } from "decode-named-character-reference";

const characterReferencePattern =
  /&(#(?:[xX][\da-fA-F]+|\d+)|[A-Za-z][A-Za-z\d]+);/g;
const formattedInlineTypes = new Set(["emphasis", "strong", "inlineCode"]);

function decodeCharacterReference(reference) {
  const value = reference.slice(1, -1);

  if (value.startsWith("#")) {
    const hexadecimal = value[1]?.toLowerCase() === "x";
    const codePoint = Number.parseInt(value.slice(hexadecimal ? 2 : 1), hexadecimal ? 16 : 10);
    if (
      !Number.isInteger(codePoint)
      || codePoint === 0
      || codePoint > 0x10ffff
      || (codePoint >= 0xd800 && codePoint <= 0xdfff)
    ) {
      return "\uFFFD";
    }
    return String.fromCodePoint(codePoint);
  }

  const decoded = decodeNamedCharacterReference(value);
  return decoded === false ? reference : decoded;
}

function decodeHtmlEntities(value) {
  return value.replace(characterReferencePattern, decodeCharacterReference);
}

function getInlineText(node) {
  if (node.type === "inlineCode") return node.value;
  if (node.type === "text") return node.value;
  return Array.isArray(node.children)
    ? node.children.map(getInlineText).join("")
    : "";
}

function startsWithWordCharacter(value) {
  return /^[\p{L}\p{N}]/u.test(value);
}

function endsWithWordCharacter(value) {
  return /[\p{L}\p{N}]$/u.test(value);
}

function normalizeChildren(node) {
  if (!Array.isArray(node.children)) return;

  for (const child of node.children) {
    if (child.type === "text") {
      child.value = decodeHtmlEntities(child.value);
    } else if (child.type !== "inlineCode" && child.type !== "code") {
      normalizeChildren(child);
    }
  }

  for (let index = 0; index < node.children.length; index += 1) {
    const current = node.children[index];
    const previous = node.children[index - 1];

    if (
      formattedInlineTypes.has(current.type)
      && previous?.type === "text"
      && endsWithWordCharacter(previous.value)
      && startsWithWordCharacter(getInlineText(current))
    ) {
      previous.value += " ";
    }

    if (
      previous
      && formattedInlineTypes.has(previous.type)
      && current.type === "text"
      && endsWithWordCharacter(getInlineText(previous))
      && (startsWithWordCharacter(current.value) || current.value.startsWith("("))
    ) {
      current.value = ` ${current.value}`;
    }
  }
}

export default function normalizeAiMessageMarkdown() {
  return (tree) => normalizeChildren(tree);
}
