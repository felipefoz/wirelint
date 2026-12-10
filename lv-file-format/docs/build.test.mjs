import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Script } from 'node:vm';
import test from 'node:test';
import { buildPage, loadDefinitions, serializeDefinitions, validateDefinitions } from './build.mjs';

test('bundles a deterministic offline page with no runtime asset requests', () => {
  const data = loadDefinitions();
  const html = buildPage(data);
  assert.equal(html, buildPage(data));
  assert.doesNotMatch(html, /<!-- ATLAS_/);
  assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=|<link\b[^>]*\brel=["']stylesheet/i);
  const embedded = html.match(/<script id="atlas-data" type="application\/json">([\s\S]*?)<\/script>/);
  assert.ok(embedded, 'definitions are embedded rather than fetched');
  assert.deepEqual(JSON.parse(embedded[1]), data);
  const script = readFileSync(new URL('./web/viewer.js', import.meta.url), 'utf8');
  assert.doesNotMatch(script, /\bfetch\s*\(|\bXMLHttpRequest\b|\bimport\s*\(/);
  assert.doesNotThrow(() => new Script(script));
});

test('rejects broken layout references and missing version-specific field sizes', () => {
  const data = loadDefinitions();
  data.binary.structures.find((item) => item.id === 'FPHb').layout = 'missing';
  assert.throws(() => validateDefinitions(data), /unknown layout/);
  const incomplete = loadDefinitions();
  delete incomplete.binary.structures.find((item) => item.id === 'LVSR')
    .fields.find((field) => field.id === 'remainder').sizeByRelease['14'];
  assert.throws(() => validateDefinitions(incomplete), /missing size for release 14/);
  const links = loadDefinitions();
  delete links.binary.layouts['link-section'].fields.find((field) => field.id === 'legacy')
    .sizeByRelease['10'];
  assert.throws(() => validateDefinitions(links), /LIvi\.legacy: missing size for release 10/);
});

test('validates embedded record definitions and expandable decoding notes', () => {
  const record = loadDefinitions();
  const path = record.binary.structures.find((item) => item.id === 'PTH0');
  path.fields[0].values = [['PTH0']];
  assert.throws(() => validateDefinitions(record), /PTH0\.ident: values must contain/);

  const notes = loadDefinitions();
  notes.binary.structures.find((item) => item.id === 'VCTP').guide.push(['Missing explanation']);
  assert.throws(() => validateDefinitions(notes), /VCTP: guide must contain/);
});

test('rejects ambiguous field identities, bad value tables and broken XML example links', () => {
  const duplicate = loadDefinitions();
  duplicate.xml.kinds[0].fields.push(structuredClone(duplicate.xml.fields[0]));
  assert.throws(() => validateDefinitions(duplicate), /duplicate id root/);
  const badValues = loadDefinitions();
  badValues.binary.structures[0].fields[0].values = ['not a value/meaning pair'];
  assert.throws(() => validateDefinitions(badValues), /value, meaning/);
  const brokenExample = loadDefinitions();
  brokenExample.xml.kinds[0].example.push(['missing-field', '<Example/>']);
  assert.throws(() => validateDefinitions(brokenExample), /example field reference/);
});

test('rejects broken evidence links and unresolved template parameters', () => {
  const brokenSource = loadDefinitions();
  brokenSource.binary.structures[0].sources.push('missing-format-source.rs');
  assert.throws(() => validateDefinitions(brokenSource), /source does not exist/);
  const placeholder = loadDefinitions();
  placeholder.xml.fields[0].name = '<{unknown}>';
  assert.throws(() => validateDefinitions(placeholder), /unknown placeholder/);
});

test('literal markup in definitions cannot terminate the inert JSON script', () => {
  const payload = { description: '</script><script>alert("example")</script>\u2028' };
  const serialized = serializeDefinitions(payload);
  assert.doesNotMatch(serialized, /<\/script/i);
  assert.deepEqual(JSON.parse(serialized), payload);
});
