// Runs the browse page's component without a DOM, against the server at argv[2], and
// prints the API requests each step made.
const fs = require('fs');
const vm = require('vm');
const [, , base, ...scripts] = process.argv;

let asked = [];
global.window = global;
global.location = { hash: '', pathname: '/', search: '' };
global.history = { pushState() {}, replaceState() {} };
global.document = { title: '', querySelector: () => null };
global.localStorage = { getItem: () => null, setItem() {} };
global.addEventListener = () => {};
global.matchMedia = () => ({ matches: false });
const realFetch = fetch;
global.fetch = (url, opts) => {
  if (!url.startsWith('api/progress')) asked.push(url.replace(/^api\//, ''));
  return realFetch(base + '/' + url, opts);
};
for (const s of scripts) vm.runInThisContext(fs.readFileSync(s, 'utf8'));

const steps = {};
const step = async (name, f) => {
  asked = [];
  await f();
  steps[name] = { asked, path: c.path, sel: c.sel, entries: c.entries.map((e) => e.name), kind: c.cur && c.cur.kind, text: (c.cur && c.cur.text) || '', note: c.note };
};
const c = browse();
c.$watch = () => {};
c.$nextTick = (f) => f();
const entry = (name) => c.entries.find((e) => e.name === name);
const doubleClick = async (e) => { c.tap(e); c.tap(e); await c.open(e); };

(async () => {
  await step('load', () => c.init());
  await step('open a directory', () => doubleClick(entry('sub')));
  await step('up', () => c.up());
  await step('open it again', () => c.open(entry('sub')));
  await step('to the top', () => c.goTo(0));
  await step('open a container', () => c.open(entry('pkg.tar')));
  await step('up from it', () => c.up());
  await step('open what does not', () => c.open(entry('bad.zip')));
  await step('and again', () => c.open(entry('bad.zip')));
  c.match = 'inner';
  await step('filter', () => c.loadLevel());
  console.log(JSON.stringify(steps));
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
