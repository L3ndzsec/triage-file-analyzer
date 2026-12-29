"use strict";

const fs = require("fs");
const path = require("path");
const assert = require("assert");
const zlib = require("zlib");
globalThis.crypto ||= require("crypto").webcrypto;
require(path.resolve(__dirname, "..", "assets", "engine.min.js"));

const engine = globalThis.SFAEngine;
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

function minimalPE() {
  const bytes = new Uint8Array(0x200), view = new DataView(bytes.buffer), pe = 0x80, coff = pe + 4, optional = coff + 20;
  bytes.set([0x4d, 0x5a], 0); view.setUint32(0x3c, pe, true); bytes.set([0x50, 0x45, 0, 0], pe);
  view.setUint16(coff, 0x14c, true); view.setUint16(coff + 2, 1, true); view.setUint16(coff + 16, 0xe0, true); view.setUint16(coff + 18, 2, true);
  view.setUint16(optional, 0x10b, true); view.setUint32(optional + 16, 0x1000, true); view.setUint32(optional + 28, 0x400000, true); view.setUint32(optional + 60, 0x200, true);
  const section = optional + 0xe0; bytes.set(Buffer.from(".text\0\0\0"), section); view.setUint32(section + 8, 0x100, true); view.setUint32(section + 12, 0x1000, true); view.setUint32(section + 16, 0x40, true); view.setUint32(section + 20, 0x1c0, true); view.setUint32(section + 36, 0x60000020, true);
  return bytes;
}

function makeZip(files, compress = false) {
  const chunks = [], central = []; let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBytes = Buffer.from(name), data = Buffer.from(content), payload = compress ? zlib.deflateRawSync(data) : data, method = compress ? 8 : 0, local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x800, 6); local.writeUInt16LE(method, 8); local.writeUInt32LE(payload.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBytes.length, 26);
    chunks.push(local, nameBytes, payload);
    const entry = Buffer.alloc(46); entry.writeUInt32LE(0x02014b50, 0); entry.writeUInt16LE(20, 4); entry.writeUInt16LE(20, 6); entry.writeUInt16LE(0x800, 8); entry.writeUInt16LE(method, 10); entry.writeUInt32LE(payload.length, 20); entry.writeUInt32LE(data.length, 24); entry.writeUInt16LE(nameBytes.length, 28); entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes); offset += local.length + nameBytes.length + payload.length;
  }
  const centralSize = central.reduce((sum, chunk) => sum + chunk.length, 0), end = Buffer.alloc(22), count = Object.keys(files).length;
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(count, 8); end.writeUInt16LE(count, 10); end.writeUInt32LE(centralSize, 12); end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...chunks, ...central, end]));
}

function minimalOleWithVbaStream() {
  const bytes = new Uint8Array(1536), view = new DataView(bytes.buffer);
  bytes.set([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]); view.setUint16(0x18, 0x003e, true); view.setUint16(0x1a, 3, true); view.setUint16(0x1c, 0xfffe, true); view.setUint16(0x1e, 9, true); view.setUint16(0x20, 6, true);
  view.setUint32(0x2c, 1, true); view.setUint32(0x30, 1, true); view.setUint32(0x38, 4096, true); view.setUint32(0x3c, 0xfffffffe, true); view.setUint32(0x44, 0xfffffffe, true); view.setUint32(0x4c, 0, true);
  for (let offset = 0x50; offset < 512; offset += 4) view.setUint32(offset, 0xffffffff, true);
  const fat = 512; view.setUint32(fat, 0xfffffffd, true); view.setUint32(fat + 4, 0xfffffffe, true); for (let offset = fat + 8; offset < 1024; offset += 4) view.setUint32(offset, 0xffffffff, true);
  function directoryEntry(offset, name, type) {
    const encoded = Buffer.from(`${name}\0`, "utf16le"); bytes.set(encoded, offset); view.setUint16(offset + 64, encoded.length, true); bytes[offset + 66] = type; bytes[offset + 67] = 1; view.setUint32(offset + 68, 0xffffffff, true); view.setUint32(offset + 72, 0xffffffff, true); view.setUint32(offset + 76, 0xffffffff, true); view.setUint32(offset + 116, 0xfffffffe, true);
  }
  directoryEntry(1024, "Root Entry", 5); directoryEntry(1152, "VBA", 2); return bytes;
}

test("detects and analyzes PE content regardless of filename", async () => {
  const bytes = minimalPE(), detection = engine.detectFileType(bytes); assert.strictEqual(detection.type, "pe");
  const report = await engine.analyzeFile(bytes, "renamed.dat"); assert.strictEqual(report.summary.detected_type, "pe"); assert.strictEqual(report.format_details.architecture, "x86"); assert.strictEqual(report.summary.sha256.length, 64);
});

test("detects PDF active-content markers", async () => {
  const bytes = new Uint8Array(Buffer.from("prefix\n%PDF-1.7\n1 0 obj<</OpenAction 2 0 R /JavaScript /URI (https://example.invalid)>>endobj\n%%EOF"));
  assert.strictEqual(engine.detectFileType(bytes).type, "pdf"); const report = await engine.analyzeFile(bytes, "invoice.bin"); const titles = report.findings.map(item => item.title); assert(titles.includes("JavaScript content")); assert(titles.includes("Automatic open action"));
});

test("detects OOXML macros and external templates", async () => {
  const bytes = makeZip({
    "[Content_Types].xml": '<Types><Override ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>',
    "_rels/.rels": '<Relationships><Relationship Type="officeDocument" Target="word/document.xml"/></Relationships>',
    "word/document.xml": "<document/>",
    "word/_rels/document.xml.rels": '<Relationships><Relationship Type="http://x/attachedTemplate" Target="https://example.invalid/t.dotm" TargetMode="External"/></Relationships>',
    "word/vbaProject.bin": "synthetic-placeholder"
  }, true);
  assert.strictEqual(engine.detectFileType(bytes).type, "office_ooxml"); const report = await engine.analyzeFile(bytes, "report.tmp"); const titles = report.findings.map(item => item.title); assert(titles.includes("VBA macro project present")); assert(titles.includes("External template relationship"));
});

test("recognizes OLE directory streams and VBA indicators", async () => {
  const bytes = minimalOleWithVbaStream();
  assert.strictEqual(engine.detectFileType(bytes).type, "office_ole"); const report = await engine.analyzeFile(bytes, "legacy.bin"); assert.strictEqual(report.summary.detected_type, "office_ole"); assert(report.findings.some(item => item.title === "VBA-related OLE streams"));
});

test("handles unsupported data gracefully", async () => {
  const bytes = new Uint8Array(Buffer.from("plain classroom fixture https://example.invalid/reference")); const report = await engine.analyzeFile(bytes, "pretend.exe"); assert.strictEqual(report.summary.detected_type, "unknown"); assert(report.findings.some(item => item.title === "Unsupported file structure"));
});

test("production page has static assets and no backend API calls", () => {
  const html = fs.readFileSync(path.resolve(__dirname, "..", "index.html"), "utf8"); const app = fs.readFileSync(path.resolve(__dirname, "..", "assets", "app.min.js"), "utf8"); const css = fs.readFileSync(path.resolve(__dirname, "..", "assets", "styles.min.css"), "utf8");
  assert(html.includes("assets/engine.min.js")); assert(html.includes("assets/app.min.js")); assert(!html.includes("/api/")); assert(!app.includes("/api/")); assert(html.includes("connect-src 'none'")); assert(html.includes('color-scheme" content="light"')); assert(html.includes('id="import-button"')); assert(html.includes('id="report-input"')); assert(app.includes("Detailed analysis data")); assert(app.includes("restored without reanalyzing")); assert(app.includes("Available after analysis")); assert(app.includes("Analyzing")); assert(app.includes("4200")); assert(css.includes(".data-table"));
});

(async () => {
  let passed = 0;
  for (const entry of tests) {
    try { await entry.fn(); passed += 1; console.log(`PASS ${entry.name}`); }
    catch (error) { console.error(`FAIL ${entry.name}`); console.error(error); process.exitCode = 1; }
  }
  console.log(`\n${passed}/${tests.length} tests passed.`); if (passed !== tests.length) process.exitCode = 1;
})();
