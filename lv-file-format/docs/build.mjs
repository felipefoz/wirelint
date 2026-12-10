/**
 * Validate curated atlas definitions and bundle a deterministic offline page.
 * The build uses only Node's standard library; it never parses LabVIEW files.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const docsDirectory = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(docsDirectory, '..', '..');
const read = (path) => readFileSync(resolve(docsDirectory, path), 'utf8');
const requireThat = (condition, message) => {
  if (!condition) throw new Error(message);
};
const text = (value) => typeof value === 'string' && value.trim().length > 0;
const unique = (items, label) => {
  requireThat(Array.isArray(items), `${label} must be an array`);
  const ids = new Set();
  for (const item of items) {
    requireThat(text(item.id) && /^[A-Za-z0-9_-]+$/.test(item.id), `${label}: invalid id`);
    requireThat(!ids.has(item.id), `${label}: duplicate id ${item.id}`);
    ids.add(item.id);
  }
  return ids;
};

/** Read the three authoring files; parse failures include the offending file. */
export function loadDefinitions() {
  return Object.fromEntries(['catalog', 'binary', 'xml'].map((name) => {
    const path = `definitions/${name}.json`;
    try {
      return [name, JSON.parse(read(path))];
    } catch (error) {
      throw new Error(`${path}: ${error.message}`, { cause: error });
    }
  }));
}

function validateSources(sources, label) {
  requireThat(Array.isArray(sources), `${label}: sources must be an array`);
  for (const source of sources) {
    requireThat(text(source) && !isAbsolute(source)
      && /^[A-Za-z0-9_./-]+$/.test(source)
      && !source.split('/').includes('..'), `${label}: invalid source path`);
    requireThat(existsSync(resolve(repositoryRoot, ...source.split('/'))),
      `${label}: source does not exist: ${source}`);
  }
}

function validateField(field, xml, releases, label) {
  for (const key of ['name', 'type', 'description', 'valueNote']) {
    requireThat(text(field[key]), `${label}: missing ${key}`);
  }
  requireThat(Array.isArray(field.values)
    && field.values.every((row) => Array.isArray(row) && row.length === 2 && row.every(text)),
  `${label}: values must contain [value, meaning] pairs`);
  if (xml) {
    for (const key of ['path', 'scope', 'origin', 'rule']) {
      requireThat(text(field[key]), `${label}: missing ${key}`);
    }
    requireThat(Number.isInteger(field.depth) && field.depth >= 0, `${label}: invalid depth`);
  } else {
    requireThat((Number.isInteger(field.offset) && field.offset >= 0)
      || text(field.offset), `${label}: missing offset or offset expression`);
    for (const release of releases) {
      const size = field.sizeByRelease ? field.sizeByRelease[release.id] : field.size;
      requireThat((Number.isInteger(size) && size >= 0) || text(size),
        `${label}: missing size for release ${release.id}`);
    }
    if (field.since !== undefined) {
      requireThat(Number.isInteger(field.since) && field.since >= 0, `${label}: invalid since`);
    }
    if (field.bits !== undefined) {
      requireThat(Array.isArray(field.bits), `${label}: bits must be an array`);
      const seen = new Set();
      for (const bit of field.bits) {
        requireThat(Number.isInteger(bit.bit) && bit.bit >= 0 && bit.bit <= 31
          && !seen.has(bit.bit) && text(bit.label), `${label}: invalid or duplicate bit`);
        seen.add(bit.bit);
      }
    }
  }
}

/** Reject incomplete definitions and broken references instead of guessing defaults. */
export function validateDefinitions(data) {
  const { catalog, binary, xml } = data;
  requireThat(text(catalog.title) && text(catalog.notice), 'Catalog needs a title and notice');
  const base = new URL(catalog.sourceBase);
  requireThat(base.protocol === 'https:' && !base.username && !base.password
    && catalog.sourceBase.endsWith('/'), 'sourceBase must be an HTTPS directory URL');
  const families = unique(catalog.families, 'families');
  requireThat(families.size === 2 && families.has('binary') && families.has('xml'),
    'Expected binary and xml families');
  for (const family of catalog.families) {
    for (const key of ['label', 'representation', 'baseTitle', 'baseDescription']) {
      requireThat(text(family[key]), `${family.id}: missing ${key}`);
    }
    const releases = unique(family.releases, `${family.id} releases`);
    requireThat(releases.has(family.defaultRelease), `${family.id}: invalid default release`);
    requireThat(family.releases.every((release) => text(release.label)
      && Number.isFinite(Number(release.id))), `${family.id}: invalid release`);
    const types = unique(family.types, `${family.id} types`);
    requireThat(types.has(family.defaultType), `${family.id}: invalid default type`);
    for (const type of family.types) {
      for (const key of ['label', 'title', 'description', 'specialization']) {
        requireThat(text(type[key]), `${type.id}: missing ${key}`);
      }
    }
  }
  const binaryFamily = catalog.families.find((family) => family.id === 'binary');
  const structures = unique(binary.structures, 'structures');
  requireThat(structures.has(binaryFamily.defaultStructure), 'Invalid default structure');
  for (const structure of binary.structures) {
    for (const key of ['title', 'coordinate', 'description', 'coverage', 'note']) {
      requireThat(text(structure[key]), `${structure.id}: missing ${key}`);
    }
    requireThat(['header', 'block', 'heap', 'record'].includes(structure.kind),
      `${structure.id}: invalid kind`);
    requireThat(structure.layout === undefined
      || Object.hasOwn(binary.layouts, structure.layout), `${structure.id}: unknown layout`);
    requireThat((structure.layout !== undefined) !== (structure.fields !== undefined),
      `${structure.id}: provide fields or a shared layout, not both`);
    const fields = structure.layout ? binary.layouts[structure.layout].fields : structure.fields;
    unique(fields, `${structure.id} fields`);
    fields.forEach((field) => validateField(field, false, binaryFamily.releases,
      `${structure.id}.${field.id}`));
    for (const release of binaryFamily.releases) {
      requireThat(text(structure.totalByRelease
        ? structure.totalByRelease[release.id] : structure.total),
      `${structure.id}: missing total for release ${release.id}`);
    }
    if (structure.guide !== undefined) {
      requireThat(Array.isArray(structure.guide) && structure.guide.every((row) =>
        Array.isArray(row) && row.length === 2 && row.every(text)),
      `${structure.id}: guide must contain [title, description] pairs`);
    }
    validateSources(structure.sources, structure.id);
  }
  const xmlFamily = catalog.families.find((family) => family.id === 'xml');
  const kinds = unique(xml.kinds, 'XML kinds');
  requireThat(kinds.size === xmlFamily.types.length
    && xmlFamily.types.every((type) => kinds.has(type.id)), 'XML kinds must match file types');
  requireThat(text(xml.coverage), 'Missing XML coverage');
  validateSources(xml.sources, 'XML');
  for (const kind of xml.kinds) {
    requireThat(text(kind.root) && text(kind.descriptionKey), `${kind.id}: missing XML names`);
    const fields = [...xml.fields, ...kind.fields];
    const ids = unique(fields, `${kind.id} fields`);
    fields.forEach((field) => validateField(field, true, [], `${kind.id}.${field.id}`));
    requireThat(kind.releaseEvidence && typeof kind.releaseEvidence === 'object'
      && Object.entries(kind.releaseEvidence).every(([release, evidence]) =>
        xmlFamily.releases.some((item) => item.id === release) && text(evidence)),
    `${kind.id}: invalid release evidence`);
    validateSources(kind.sources, kind.id);
    for (const line of [...xml.example, ...kind.example]) {
      requireThat(Array.isArray(line) && line.length === 2
        && ids.has(line[0]) && text(line[1]), `${kind.id}: invalid example field reference`);
    }
    const serialized = JSON.stringify(kind) + JSON.stringify(xml.fields) + JSON.stringify(xml.example);
    const allowed = new Set(['root', 'descriptionKey', 'id']);
    for (const match of serialized.matchAll(/\{([A-Za-z]+)\}/g)) {
      requireThat(allowed.has(match[1]), `${kind.id}: unknown placeholder ${match[1]}`);
    }
  }
}

/** Embed inert JSON safely, including literal closing-script text in descriptions. */
export function serializeDefinitions(data) {
  return JSON.stringify(data).replaceAll('<', '\\u003c')
    .replaceAll('\u2028', '\\u2028').replaceAll('\u2029', '\\u2029');
}

/** Produce identical bytes on Windows and Linux; no timestamps or local paths. */
export function buildPage(data = loadDefinitions()) {
  validateDefinitions(data);
  const assets = {
    DATA: serializeDefinitions(data),
    CSS: read('web/styles.css'),
    JS: read('web/viewer.js'),
  };
  requireThat(!/<\/style/i.test(assets.CSS) && !/<\/script/i.test(assets.JS),
    'Viewer sources must not contain closing HTML raw-text tags');
  const template = read('web/template.html');
  for (const name of Object.keys(assets)) {
    requireThat(template.split(`<!-- ATLAS_${name} -->`).length === 2,
      `Template must contain exactly one ATLAS_${name} marker`);
  }
  return template.replace(/<!-- ATLAS_(DATA|CSS|JS) -->/g, (_, name) => assets[name])
    .replaceAll('\r\n', '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const args = process.argv.slice(2);
    requireThat(args.length === 0 || (args.length === 1 && args[0] === '--check'),
      'Usage: node build.mjs [--check]');
    const output = buildPage();
    const path = resolve(docsDirectory, 'index.html');
    if (args[0] === '--check') {
      requireThat(existsSync(path) && readFileSync(path, 'utf8').replaceAll('\r\n', '\n') === output,
        'Generated atlas is missing or stale. Run node lv-file-format/docs/build.mjs');
      console.log('Atlas is current.');
    } else {
      writeFileSync(path, output, 'utf8');
      console.log('Built lv-file-format/docs/index.html');
    }
  } catch (error) {
    console.error(`Atlas build failed: ${error.message}`);
    process.exitCode = 1;
  }
}
