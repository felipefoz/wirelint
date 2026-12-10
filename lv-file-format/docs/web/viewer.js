/* Render curated definitions only. No binary/XML parser or runtime asset loading. */
'use strict';

const $ = (id) => document.getElementById(id);
addEventListener('error', (event) => {
  $('error').hidden = false;
  $('error').textContent = `Atlas error: ${event.message}`;
});
const atlas = JSON.parse($('atlas-data').textContent);
const families = new Map(atlas.catalog.families.map((family) => [family.id, family]));
const structures = new Map(atlas.binary.structures.map((structure) => [structure.id, structure]));
const xmlKinds = new Map(atlas.xml.kinds.map((kind) => [kind.id, kind]));
const states = Object.fromEntries(atlas.catalog.families.map((family) => [family.id, {
  type: family.defaultType, release: family.defaultRelease, compare: '',
  structure: family.defaultStructure, selected: family.id === 'binary' ? 'filetype' : 'description',
}]));
let activeFamily = 'binary';
const state = () => states[activeFamily];
const family = () => families.get(activeFamily);
const offset = (value) => typeof value === 'number'
  ? `0x${value.toString(16).toUpperCase().padStart(2, '0')}` : value;

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function button(text, action, id, key) {
  const element = node('button', '', text);
  element.type = 'button';
  element.dataset.action = action;
  element.dataset.id = id;
  element.dataset.key = key || `${action}-${id}`;
  return element;
}

function sourceList(paths) {
  const list = node('ul');
  for (const path of paths) {
    const item = node('li');
    const link = node('a', '', path);
    link.href = new URL(path.split('/').map(encodeURIComponent).join('/'),
      atlas.catalog.sourceBase).href;
    item.append(link);
    list.append(item);
  }
  return list;
}

function section(parent, title, text) {
  const element = node('section', 'detail-section');
  element.append(node('h4', '', title), node('p', '', text));
  parent.append(element);
  return element;
}

function values(parent, field) {
  const element = node('section', 'values');
  element.append(node('h4', '', 'Possible values / examples'));
  const rows = [...field.values];
  for (const bit of field.bits || []) {
    rows.push([`bit ${bit.bit}: 0 / 1`,
      `${bit.label}: clear / set${bit.disputed ? ' (disputed)' : ''}`]);
  }
  if (rows.length) {
    const table = node('table');
    table.setAttribute('aria-label', 'Possible values and meanings');
    const body = node('tbody');
    for (const row of rows) {
      const tr = node('tr');
      row.forEach((value) => tr.append(node('td', '', value)));
      body.append(tr);
    }
    table.append(body);
    element.append(table);
  }
  element.append(node('p', '', field.valueNote));
  parent.append(element);
}

function notebook(field, metadata, sources, coverage, label) {
  const detail = $('detail');
  detail.replaceChildren(node('div', 'eyebrow', label), node('h3', '', field.name));
  const disputed = (field.bits || []).some((bit) => bit.disputed);
  detail.append(node('span', `badge${field.opaque || disputed ? ' uncertain' : ''}`,
    field.opaque ? 'Not fully described' : disputed ? 'Conflicting evidence' : 'Curated reference'));
  detail.append(node('p', '', field.description));
  const dl = node('dl');
  for (const [key, value] of metadata) dl.append(node('dt', '', key), node('dd', '', value));
  detail.append(dl);
  values(detail, field);
  if (field.bits) {
    const bits = section(detail, 'Bit map / high to low', 'Unlabelled bits are not assumed reserved or zero.');
    const grid = node('div', 'bit-grid');
    for (let i = 31; i >= 0; i--) {
      const bit = field.bits.find((item) => item.bit === i);
      const cell = node('span', `bit${bit ? ' known' : ''}${bit?.disputed ? ' disputed' : ''}`, i);
      cell.title = bit ? `${bit.label}${bit.disputed ? ' (disputed)' : ''}` : 'Not described here';
      grid.append(cell);
    }
    bits.append(grid);
  }
  if (field.note) section(detail, 'Caveat / open question', field.note);
  section(detail, 'Coverage and release evidence', coverage);
  section(detail, 'Sources', 'Repository links; format attribution is in the third-party notices.')
    .append(sourceList(sources));
}

function fieldTable(headings, rows) {
  $('field-headings').replaceChildren(...headings.map((heading) => node('th', '', heading)));
  $('fields').replaceChildren();
  for (const { field, cells } of rows) {
    const tr = node('tr', field.id === state().selected ? 'selected' : '');
    for (let i = 0; i < cells.length; i++) {
      const td = node('td');
      if (i === 1) td.append(button(cells[i], 'field', field.id, `table-${field.id}`));
      else td.textContent = cells[i];
      tr.append(td);
    }
    $('fields').append(tr);
  }
}

function resolveFields(structure, release) {
  const fields = structure.layout
    ? atlas.binary.layouts[structure.layout].fields : structure.fields;
  return fields.filter((field) => field.since === undefined || Number(release) >= field.since)
    .map((field) => ({ ...field, size: field.sizeByRelease ? field.sizeByRelease[release] : field.size }));
}

const differs = (field, peers) => {
  const peer = peers.find((item) => item.id === field.id);
  return !peer || peer.size !== field.size || peer.offset !== field.offset;
};

function byteLayout(structure, release, comparison, peers) {
  const layout = node('div', 'layout');
  const title = node('div', 'layout-title');
  title.append(node('strong', '', `${family().releases.find((item) => item.id === release).label}${comparison ? ' / comparison' : ''}`),
    node('span', '', structure.totalByRelease ? structure.totalByRelease[release] : structure.total));
  const strip = node('div', 'strip');
  for (const field of resolveFields(structure, release)) {
    const element = button('', 'field', field.id, `${comparison ? 'compare' : 'diagram'}-${field.id}`);
    element.className = `segment${field.opaque ? ' opaque' : ''}${peers && differs(field, peers) ? ' changed' : ''}`;
    element.style.flexGrow = typeof field.size === 'number' ? Math.max(1.7, Math.sqrt(field.size)) : 4;
    element.setAttribute('aria-pressed', String(field.id === state().selected));
    element.setAttribute('aria-label', `${field.name}, offset ${offset(field.offset)}, ${field.size} bytes${comparison ? ', comparison' : ''}`);
    element.append(node('strong', '', field.name), node('small', '', `${field.size} B`));
    strip.append(element);
  }
  layout.append(title, node('div', 'ruler', `${structure.coordinate} + 0 / schematic, not to scale`), strip);
  return layout;
}

function renderGuide(structure) {
  const visible = structure.kind === 'heap' || !!structure.guide;
  $('guide').hidden = !visible;
  $('guide').replaceChildren();
  if (!visible) return;
  $('guide').append(node('h2', '', 'Decoding details'),
    node('p', '', structure.kind === 'heap'
      ? 'Section envelope > node grammar > class and tag vocabulary > fields. Expand only the level of interest.'
      : 'Expand a topic for decoding, validation and writing contracts from the current implementation.'));
  for (const [index, [title, description]] of (structure.guide || [
    ['Unmapped variant', structure.coverage],
  ]).entries()) {
    const details = node('details');
    details.dataset.remember = `guide-${structure.id}-${index}`;
    details.append(node('summary', '', title), node('p', '', description));
    $('guide').append(details);
  }
}

function renderBinary() {
  const current = state();
  const structure = structures.get(current.structure);
  const fields = resolveFields(structure, current.release);
  const peers = current.compare ? resolveFields(structure, current.compare) : [];
  const union = [...fields, ...peers.filter((peer) => !fields.some((field) => field.id === peer.id))];
  if (!union.some((field) => field.id === current.selected)) current.selected = union[0]?.id;
  document.querySelectorAll('[data-action="structure"]').forEach((element) => {
    element.setAttribute('aria-pressed', String(element.dataset.id === structure.id));
  });
  $('structure-description').textContent = `${structure.id} / ${structure.title}. ${structure.description}`;
  $('layout-title').textContent = `${structure.id} / ${structure.kind === 'heap' ? 'node grammar' : 'byte layout'}`;
  $('layout-scope').textContent = 'Schematic reference';
  $('notebook-title').textContent = 'Field notebook';
  $('example').hidden = true;
  $('layouts').replaceChildren();
  renderGuide(structure);
  if (fields.length) {
    $('layouts').append(byteLayout(structure, current.release, false, current.compare ? peers : null));
    if (current.compare) $('layouts').append(byteLayout(structure, current.compare, true, fields));
  } else {
    $('layouts').append(node('p', 'empty', 'No byte layout documented for this variant. Other heap variants are not substituted.'));
  }
  $('layouts').append(node('p', 'diagram-note', structure.note));
  let comparison = `Single-release context. ${structure.coverage}`;
  if (current.compare) {
    const changes = union.filter((field) => differs(field, fields) || differs(field, peers));
    comparison = fields.length
      ? `${changes.length} documented field layout difference(s). Only presence, offset and size are compared; this does not establish semantic equivalence. ${structure.coverage}`
      : `Comparison unavailable: no layout is documented. ${structure.coverage}`;
  }
  $('comparison').textContent = comparison;
  fieldTable(['Offset', 'Field', 'Size', 'Documentation'], union.map((field) => {
    const present = fields.some((item) => item.id === field.id);
    return { field, cells: [present ? offset(field.offset) : '--', field.name,
      present ? `${field.size} B` : 'Not present',
      !present ? 'Comparison only' : field.opaque ? 'Not described here' : 'Documented'] };
  }));
  const selected = union.find((field) => field.id === current.selected);
  if (selected) {
    const present = fields.some((field) => field.id === selected.id);
    notebook(selected, [[`${structure.coordinate} offset`, offset(selected.offset)],
      ['Size', `${selected.size} bytes`], ['Type', selected.type]],
    structure.sources, structure.coverage, `${structure.id}${present ? '' : ' / comparison only'}`);
  } else {
    $('detail').replaceChildren(node('h3', '', structure.id), node('p', '', structure.coverage));
    values($('detail'), { values: [], valueNote: 'No field value domains documented for this variant.' });
    $('detail').append(sourceList(structure.sources));
  }
  $('footer').textContent = `lv-file-format / offsets relative to ${structure.coordinate} / no file parsing`;
}

function interpolate(value, kind) {
  if (typeof value === 'string') return value.replace(/\{(root|descriptionKey|id)\}/g, (_, key) => kind[key]);
  if (Array.isArray(value)) return value.map((item) => interpolate(item, kind));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, interpolate(item, kind)]));
  }
  return value;
}

function renderXml() {
  const current = state();
  const kind = xmlKinds.get(current.type);
  const fields = interpolate([...atlas.xml.fields, ...kind.fields], kind);
  if (!fields.some((field) => field.id === current.selected)) current.selected = fields[0].id;
  const evidence = kind.releaseEvidence[current.release];
  $('structure-description').textContent = atlas.xml.coverage;
  $('layout-title').textContent = 'Element map';
  $('layout-scope').textContent = 'Current reader / not an XSD';
  $('notebook-title').textContent = 'Element notebook';
  $('guide').hidden = true;
  $('layouts').replaceChildren(node('p', 'diagram-note',
    'Current reader / observed vocabulary. This map is separate from release-specific schema evidence.'));
  const tree = node('div', 'xml-tree');
  for (const field of fields) {
    const element = button('', 'field', field.id, `tree-${field.id}`);
    element.className = 'xml-node';
    element.style.marginLeft = `${field.depth * 18}px`;
    element.setAttribute('aria-pressed', String(field.id === current.selected));
    element.append(node('span', '', field.name), node('small', '', `${field.origin} / ${field.scope}`));
    tree.append(element);
  }
  $('layouts').append(tree);
  let comparison = evidence || 'No definition verified for this release. The reader map is not a historical schema.';
  if (current.compare) {
    comparison += !evidence || !kind.releaseEvidence[current.compare]
      ? ' Comparison unavailable: release evidence is missing. No unchanged layout is inferred.'
      : current.compare === current.release ? ' Same release selected; no cross-release comparison.'
        : ' A historical schema comparison is not yet documented.';
  }
  $('comparison').textContent = comparison;
  $('example').hidden = false;
  $('example').replaceChildren(node('h3', '', evidence
    ? 'Annotated XML / illustrative, not a complete file' : 'Release example / not documented'));
  if (evidence) {
    const lines = interpolate([...atlas.xml.example, ...kind.example,
      ['root', '</{root}>']], kind);
    const code = node('div', 'xml-code');
    lines.forEach(([id, text], index) => {
      const element = button(`${String(index + 1).padStart(2, ' ')}  ${text}`,
        'field', id, `example-${index}`);
      element.className = 'xml-line';
      element.setAttribute('aria-pressed', String(id === current.selected));
      code.append(element);
    });
    $('example').append(code, node('p', 'example-note',
      'Authored illustration, not parsed file contents. Ellipses are omitted payloads. Click a line for its definition.'));
  } else {
    $('example').append(node('p', 'empty', 'No historical example is inferred from another release.'));
  }
  fieldTable(['Scope', 'Element / property', 'Type', 'Evidence'], fields.map((field) => ({
    field, cells: [field.scope, field.name, field.type, field.opaque ? 'Payload not decoded' : 'Reader reference'],
  })));
  const selected = fields.find((field) => field.id === current.selected);
  notebook(selected, [['Path (XPath-style)', selected.path], ['Type', selected.type],
    ['Scope', selected.scope], ['Reader contract', selected.rule]],
  [...atlas.xml.sources, ...kind.sources],
  `${evidence || 'Selected release applicability unknown.'} ${atlas.xml.coverage}`,
  `Native XML / ${kind.root}`);
  $('footer').textContent = 'lv-file-format / paths and scope replace byte offsets / no file parsing';
}

function options(select, comparison) {
  const items = comparison ? [{ id: '', label: 'No comparison' }, ...family().releases] : family().releases;
  select.replaceChildren(...items.map((item) => {
    const option = node('option', '', item.label);
    option.value = item.id;
    return option;
  }));
  select.value = comparison ? state().compare : state().release;
}

function render() {
  const focused = document.activeElement?.dataset.key;
  const expanded = new Set([...document.querySelectorAll('details[data-remember][open]')]
    .map((element) => element.dataset.remember));
  const current = state();
  const definition = family();
  const type = definition.types.find((item) => item.id === current.type);
  document.querySelectorAll('[data-action="family"]').forEach((element) => {
    element.setAttribute('aria-pressed', String(element.dataset.id === activeFamily));
  });
  $('types').replaceChildren(node('span', 'eyebrow', 'File type'));
  for (const item of definition.types) {
    const element = button(item.label, 'type', item.id);
    element.setAttribute('aria-pressed', String(item.id === type.id));
    $('types').append(element);
  }
  $('file-label').textContent = type.label;
  $('file-title').textContent = type.title;
  $('description').textContent = type.description;
  $('representation').textContent = definition.representation;
  $('breadcrumb').textContent = `${definition.label} / ${type.label}${activeFamily === 'binary' ? ` / ${current.structure}` : ''}`;
  $('container').hidden = activeFamily !== 'binary';
  $('base-title').textContent = definition.baseTitle;
  $('base-description').textContent = definition.baseDescription;
  $('type-title').textContent = type.label;
  $('type-description').textContent = type.specialization;
  options($('release'), false);
  options($('compare'), true);
  $('swap').disabled = !current.compare;
  if (activeFamily === 'binary') renderBinary();
  else renderXml();
  document.querySelectorAll('details[data-remember]').forEach((element) => {
    element.open = expanded.has(element.dataset.remember);
  });
  if (focused) document.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
}

document.addEventListener('click', (event) => {
  const target = event.target.closest('[data-action]');
  if (!target) return;
  switch (target.dataset.action) {
    case 'family': activeFamily = target.dataset.id; break;
    case 'type': state().type = target.dataset.id; break;
    case 'structure':
      state().structure = target.dataset.id;
      state().selected = undefined;
      break;
    case 'field': state().selected = target.dataset.id; break;
    case 'swap':
      if (!state().compare) return;
      [state().release, state().compare] = [state().compare, state().release];
      break;
    default: throw new Error(`Unknown atlas action: ${target.dataset.action}`);
  }
  render();
});
$('release').addEventListener('change', () => { state().release = $('release').value; render(); });
$('compare').addEventListener('change', () => { state().compare = $('compare').value; render(); });

document.title = atlas.catalog.title;
$('notice').textContent = atlas.catalog.notice;
$('container-title').textContent = families.get('binary').baseTitle;
$('container-description').textContent = families.get('binary').baseDescription;
for (const definition of atlas.catalog.families) {
  $('families').append(button(definition.label, 'family', definition.id));
}
for (const structure of atlas.binary.structures) {
  const element = button(`${structure.id} / ${structure.title}`, 'structure', structure.id);
  const target = structure.kind === 'header' ? 'headers'
    : structure.kind === 'record' ? 'records' : 'blocks';
  $(target).append(element);
}
$('references').replaceChildren(...sourceList([
  'lv-file-format/THIRD_PARTY_NOTICES.md',
  'docs/decisions/0050-shared-labview-format-crate.md',
  'lv-file-format/docs/index.md',
]).children);
render();
