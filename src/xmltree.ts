import { protocolError } from "./errors.js";

/**
 * An element of a parsed XML document, kept the way Python's ElementTree keeps it: the character data before the
 * first child is its text, the character data after an element's end tag its tail.
 */
export class XmlNode {
  attrs: XmlAttr[] = [];
  text = "";
  hasText = false;
  children: XmlNode[] = [];
  tail = "";
  hasTail = false;

  constructor(public tag: string) {}

  /** An attribute's value, or undefined. */
  get(name: string): string | undefined {
    return this.attrs.find((a) => a.name === name)?.value;
  }

  getDefault(name: string, def: string): string {
    return this.get(name) ?? def;
  }

  /** The element and its descendants named tag, in document order. */
  iter(tag: string, out: XmlNode[] = []): XmlNode[] {
    if (this.tag === tag) out.push(this);
    for (const c of this.children) c.iter(tag, out);
    return out;
  }

  /** Follows a path of child names ("Payload/Root"). */
  findAll(path: string): XmlNode[] {
    let level: XmlNode[] = [this];
    for (const step of path.split("/")) {
      const next: XmlNode[] = [];
      for (const e of level) for (const c of e.children) if (c.tag === step) next.push(c);
      level = next;
    }
    return level;
  }

  find(path: string): XmlNode | undefined {
    return this.findAll(path)[0];
  }
}

export interface XmlAttr {
  name: string;
  value: string;
}

// The XML parser reads the documents controllers send as ElementTree.fromstring reads them, with namespaces
// expanded to {URI}local, and refuses what s7commplus-lean's Xml.lean refuses: names outside ASCII, processing
// instructions other than the declaration, a document type declaration with more than a name, and an encoding
// other than UTF-8. None of these has been seen in a controller document.

const xmlNamespace = "http://www.w3.org/XML/1998/namespace";
const xmlnsNamespace = "http://www.w3.org/2000/xmlns/";

class XmlError extends Error {}
const errXML = (): XmlError => new XmlError("XML document is not well-formed");

const xmlSpace = (c: string | undefined): boolean => c === " " || c === "\t" || c === "\n" || c === "\r";
const xmlNameStart = (c: string | undefined): boolean =>
  c !== undefined && c.length === 1 && ((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c === "_");
const xmlNameChar = (c: string | undefined): boolean =>
  xmlNameStart(c) || (c !== undefined && c.length === 1 && ((c >= "0" && c <= "9") || c === "-" || c === "."));

function isXMLChar(c: number): boolean {
  return (
    c === 9 ||
    c === 10 ||
    c === 13 ||
    (c >= 0x20 && c <= 0xd7ff) ||
    (c >= 0xe000 && c <= 0xfffd) ||
    (c >= 0x10000 && c <= 0x10ffff)
  );
}

interface Binding {
  prefix: string;
  uri: string;
}

const maxXMLDepth = 4096;

class Parser {
  i = 0;
  depth = 0;

  constructor(readonly s: string[]) {}

  get len(): number {
    return this.s.length - this.i;
  }

  ch(k = 0): string | undefined {
    return this.s[this.i + k];
  }

  at(lit: string): boolean {
    if (this.len < lit.length) return false;
    for (let k = 0; k < lit.length; k++) if (this.s[this.i + k] !== lit[k]) return false;
    return true;
  }

  skipSpaces(): void {
    while (this.len > 0 && xmlSpace(this.ch())) this.i++;
  }

  ncName(): string | undefined {
    if (this.len === 0 || !xmlNameStart(this.ch())) return undefined;
    let n = 1;
    while (n < this.len && xmlNameChar(this.ch(n))) n++;
    const name = this.s.slice(this.i, this.i + n).join("");
    this.i += n;
    return name;
  }

  /** An ASCII name with at most one colon between two parts. */
  name(): string {
    const prefix = this.ncName();
    if (prefix === undefined) throw errXML();
    if (this.ch() === ":") {
      this.i++;
      const local = this.ncName();
      if (local === undefined || this.ch() === ":") throw errXML();
      return prefix + ":" + local;
    }
    return prefix;
  }

  attrValue(): string {
    const q = this.ch();
    if (q !== '"' && q !== "'") throw errXML();
    let end = 1;
    while (end < this.len && this.ch(end) !== q) end++;
    if (end === this.len) throw errXML();
    const raw: string[] = [];
    for (let k = 1; k < end; k++) {
      let c = this.ch(k)!;
      if (c === "<") throw errXML();
      if (c === "\t" || c === "\n") c = " ";
      raw.push(c);
    }
    this.i += end + 1;
    return xmlReferences(raw).join("");
  }

  /** The attributes of a start tag up to its > or />. */
  attributes(): XmlAttr[] {
    const out: XmlAttr[] = [];
    for (;;) {
      const before = this.len;
      this.skipSpaces();
      if (this.ch() === ">" || this.ch() === "/") return out;
      if (this.len === before) throw errXML();
      const n = this.name();
      if (out.some((a) => a.name === n)) throw errXML();
      this.skipSpaces();
      if (this.ch() !== "=") throw errXML();
      this.i++;
      this.skipSpaces();
      out.push({ name: n, value: this.attrValue() });
    }
  }

  /** Reads past the --> of a comment after its <!--. */
  comment(): void {
    while (this.len > 0) {
      if (this.at("--")) {
        if (this.at("-->")) {
          this.i += 3;
          return;
        }
        throw errXML();
      }
      this.i++;
    }
    throw errXML();
  }

  /** Reads an element after its <. */
  element(env: Binding[]): XmlNode {
    if (++this.depth > maxXMLDepth) throw errXML();
    try {
      const qname = this.name();
      const raw = this.attributes();
      env = xmlDeclare(env, raw);
      const n = new XmlNode(xmlExpand(env, true, qname));
      for (const a of raw) {
        if (a.name === "xmlns" || a.name.startsWith("xmlns:")) continue;
        const name = xmlExpand(env, false, a.name);
        if (n.attrs.some((b) => b.name === name)) throw errXML();
        n.attrs.push({ name, value: a.value });
      }
      if (this.at("/>")) {
        this.i += 2;
        return n;
      }
      if (!this.at(">")) throw errXML();
      this.i++;
      for (;;) {
        if (this.at("</")) {
          this.i += 2;
          let end: string;
          try {
            end = this.name();
          } catch {
            throw errXML();
          }
          if (end !== qname) throw errXML();
          this.skipSpaces();
          if (!this.at(">")) throw errXML();
          this.i++;
          return n;
        } else if (this.at("<!--")) {
          this.i += 4;
          this.comment();
        } else if (this.at("<![CDATA[")) {
          this.i += 9;
          let end = -1;
          for (let k = 0; k + 3 <= this.len; k++) {
            if (this.ch(k) === "]" && this.ch(k + 1) === "]" && this.ch(k + 2) === ">") {
              end = k;
              break;
            }
          }
          if (end < 0) throw errXML();
          addXMLData(n, this.s.slice(this.i, this.i + end));
          this.i += end + 3;
        } else if (this.at("<!") || this.at("<?")) {
          throw errXML();
        } else if (this.at("<")) {
          this.i++;
          n.children.push(this.element(env));
        } else if (this.len === 0) {
          throw errXML();
        } else {
          let end = 0;
          while (end < this.len && this.ch(end) !== "<") end++;
          const raw = this.s.slice(this.i, this.i + end);
          if (raw.join("").includes("]]>")) throw errXML();
          addXMLData(n, xmlReferences(raw));
          this.i += end;
        }
      }
    } finally {
      this.depth--;
    }
  }

  /** Skips white space and comments outside the root element. */
  misc(): void {
    for (;;) {
      this.skipSpaces();
      if (!this.at("<!--")) return;
      this.i += 4;
      this.comment();
    }
  }

  declValue(): string {
    const q = this.ch();
    if (q !== '"' && q !== "'") throw errXML();
    for (let k = 1; k < this.len; k++) {
      if (this.ch(k) === q) {
        const v = this.s.slice(this.i + 1, this.i + k).join("");
        this.i += k + 1;
        return v;
      }
    }
    throw errXML();
  }

  /** Reads ` key = "value"` of the declaration; undefined when key does not follow white space there. */
  pseudoAttr(key: string): string | undefined {
    const saved = this.i;
    this.skipSpaces();
    if (this.i === saved || !this.at(key)) {
      this.i = saved;
      return undefined;
    }
    this.i += key.length;
    this.skipSpaces();
    if (!this.at("=")) throw errXML();
    this.i++;
    this.skipSpaces();
    return this.declValue();
  }

  /** Reads the XML declaration after <?xml. */
  declaration(): void {
    if (this.pseudoAttr("version") !== "1.0") throw errXML();
    const enc = this.pseudoAttr("encoding");
    if (enc !== undefined && enc.toLowerCase() !== "utf-8") throw errXML();
    const standalone = this.pseudoAttr("standalone");
    if (standalone !== undefined && standalone !== "yes" && standalone !== "no") throw errXML();
    this.skipSpaces();
    if (!this.at("?>")) throw errXML();
    this.i += 2;
  }
}

function xmlDigits(base: number, ds: string[]): number | undefined {
  if (ds.length === 0) return undefined;
  let v = 0;
  for (const d of ds) {
    let x: number;
    if (d >= "0" && d <= "9" && d.length === 1) x = d.charCodeAt(0) - 48;
    else if (base === 16 && d >= "a" && d <= "f" && d.length === 1) x = d.charCodeAt(0) - 87;
    else if (base === 16 && d >= "A" && d <= "F" && d.length === 1) x = d.charCodeAt(0) - 55;
    else return undefined;
    v = v * base + x;
    if (v > 0x10ffff) v = 0x110000;
  }
  return v;
}

function xmlReference(body: string[]): string {
  if (body[0] === "#") {
    const n = body[1] === "x" ? xmlDigits(16, body.slice(2)) : xmlDigits(10, body.slice(1));
    if (n === undefined || n > 0x10ffff || !isXMLChar(n)) throw errXML();
    return String.fromCodePoint(n);
  }
  switch (body.join("")) {
    case "lt":
      return "<";
    case "gt":
      return ">";
    case "amp":
      return "&";
    case "quot":
      return '"';
    case "apos":
      return "'";
  }
  throw errXML();
}

/** Replaces the character and entity references in cs. */
function xmlReferences(cs: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < cs.length; i++) {
    if (cs[i] !== "&") {
      out.push(cs[i]!);
      continue;
    }
    let j = i + 1;
    while (j < cs.length && cs[j] !== ";") j++;
    if (j === cs.length) throw errXML();
    out.push(xmlReference(cs.slice(i + 1, j)));
    i = j;
  }
  return out;
}

function xmlDeclare(env: Binding[], attrs: XmlAttr[]): Binding[] {
  let out = env;
  for (const a of attrs) {
    if (a.name === "xmlns") {
      if (a.value === xmlNamespace || a.value === xmlnsNamespace) throw errXML();
      out = [...out, { prefix: "", uri: a.value }];
    } else if (a.name.startsWith("xmlns:")) {
      const prefix = a.name.slice(6);
      if (
        prefix === "xml" ||
        prefix === "xmlns" ||
        a.value === "" ||
        a.value === xmlNamespace ||
        a.value === xmlnsNamespace
      ) {
        throw errXML();
      }
      out = [...out, { prefix, uri: a.value }];
    }
  }
  return out;
}

function xmlLookup(env: Binding[], prefix: string): string | undefined {
  for (let i = env.length - 1; i >= 0; i--) if (env[i]!.prefix === prefix) return env[i]!.uri;
  return undefined;
}

/** A name as ElementTree gives it: {URI}local in a namespace. An attribute without a prefix is in no namespace. */
function xmlExpand(env: Binding[], isElement: boolean, qname: string): string {
  const colon = qname.indexOf(":");
  if (colon < 0) {
    const uri = xmlLookup(env, "");
    if (isElement && uri !== undefined && uri !== "") return "{" + uri + "}" + qname;
    return qname;
  }
  const prefix = qname.slice(0, colon);
  const local = qname.slice(colon + 1);
  if (prefix === "xml") return "{" + xmlNamespace + "}" + local;
  const uri = xmlLookup(env, prefix);
  if (uri !== undefined) return "{" + uri + "}" + local;
  throw errXML();
}

function addXMLData(n: XmlNode, d: string[]): void {
  if (d.length === 0) return;
  if (n.children.length === 0) {
    n.text += d.join("");
    n.hasText = true;
  } else {
    const last = n.children[n.children.length - 1]!;
    last.tail += d.join("");
    last.hasTail = true;
  }
}

/** Parses a whole document as ElementTree.fromstring does and returns its root; throws a ProtocolError. */
export function parseXML(text: string): XmlNode {
  try {
    return parseXMLRaw(text);
  } catch (e) {
    if (e instanceof XmlError) throw protocolError(e.message);
    throw e;
  }
}

function parseXMLRaw(text: string): XmlNode {
  const cs: string[] = [];
  const input = [...text];
  for (let i = 0; i < input.length; i++) {
    let c = input[i]!;
    if (c === "\r") {
      if (input[i + 1] === "\n") i++;
      c = "\n";
    }
    if (!isXMLChar(c.codePointAt(0)!) || (c.length === 1 && c.charCodeAt(0) >= 0xd800 && c.charCodeAt(0) < 0xe000)) {
      throw errXML();
    }
    cs.push(c);
  }
  const p = new Parser(cs);
  if (p.at("<?xml") && p.len > 5) {
    if (!xmlSpace(p.ch(5))) throw errXML();
    p.i += 5;
    p.declaration();
  }
  p.misc();
  if (p.at("<!DOCTYPE") && p.len > 9 && xmlSpace(p.ch(9))) {
    p.i += 9;
    p.skipSpaces();
    p.name();
    p.skipSpaces();
    if (!p.at(">")) throw errXML();
    p.i++;
    p.misc();
  }
  if (p.at("<!") || p.at("<?") || !p.at("<")) throw errXML();
  p.i++;
  const root = p.element([]);
  p.misc();
  if (p.len !== 0) throw errXML();
  return root;
}
