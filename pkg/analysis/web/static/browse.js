// The browse page: one Alpine component over api/info, api/level, api/preview and
// api/raw, on what it shares with the diff page (shared.js).
function browse() {
  const u = window.unbrick;
  // Entries of the levels listed since the page was loaded, by levelQuery.
  const listed = new Map();
  return {
    ...u.nav({
      watch: ['match', 'grep'],
      writeExtra: (c, u) => {
        if (c.match) u.set('match', c.match);
        if (c.grep) u.set('grep', c.grep);
      },
      readExtra: (c, u) => {
        c.match = u.get('match') || '';
        c.grep = u.get('grep') || '';
      },
      keys: (ev, c) => {
        switch (ev.key) {
          case 'w': c.wrap = !c.wrap; return true;
          case 'p': c.pretty = !c.pretty; c.reload(); return true;
        }
        return false;
      },
      onMove: (c) => { c.cur = null; },
      onRestore: (c) => { c.cur = null; },
    }),
    match: '',
    grep: '',
    filtering: false,
    filterError: '',
    _filterTimer: null,
    info: { title: '', recon: false },
    cur: null,
    pretty: true,
    wrap: u.store.get('browse-wrap', true),
    loading: false,
    error: '',
    note: '',
    _seq: 0,

    async init() {
      this.$watch('wrap', (v) => u.store.set('browse-wrap', v));
      this.startUrl();
      u.watchProgress(this);
      const info = async () => {
        try { this.info = await u.get('api/info'); document.title = this.info.title || 'Browse'; } catch (e) { this.error = String(e.message || e); }
      };
      await Promise.all([this.loadLevel(), info()]);
    },

    // askLevel is the level at path and a promise of the preview of the entry called sel,
    // or of the first. A level listed before is not asked for again, and has no preview.
    async askLevel(path, sel) {
      const query = this.levelQuery(path);
      const key = u.q(query);
      if (listed.has(key)) return { entries: listed.get(key) };
      const got = await u.getLevel('api/level?' + u.q([...query, ['preview', '1'], ...(sel ? [['name', sel]] : []), ...this.rawQuery()]));
      listed.set(key, got.entries);
      return got;
    },

    // loadLevel shows the level at path: got, if askLevel has answered for it already.
    async loadLevel(got) {
      const seq = ++this._seq;
      this.loading = true; this.error = '';
      try {
        got = got || await this.askLevel(this.path, this.sel);
      } catch (e) {
        if (seq !== this._seq) return;
        // A place that is not there is the top.
        if (this.path.length) { this.path = []; this.sel = ''; return this.loadLevel(); }
        this.error = String(e.message || e);
        got = { entries: [] };
      }
      if (seq !== this._seq) return; // the page has moved on
      this.loading = false;
      this.entries = got.entries;
      if (!this.entries.some((e) => e.name === this.sel)) this.sel = this.entries.length ? this.entries[0].name : '';
      await this.reload(undefined, got.preview);
    },

    // reload shows the preview of the selected entry: what the promise preview gives, if
    // it is of that entry, or else asked for. The report that recon is still making is
    // asked for again until it lands.
    async reload(again, preview) {
      const e = this.entries.find((e) => e.name === this.sel);
      if (!e) { this.cur = null; return; }
      const seq = again ?? ++this._seq;
      if (again === undefined && this.cur && this.cur.entry.name !== e.name) this.cur = null;
      this.note = '';
      if (e.dir) { this.cur = { entry: e, kind: 'dir' }; this.loading = false; return; } // all there is to say
      this.loading = true;
      try {
        let r = await preview;
        if (seq !== this._seq) return;
        if (!r || r.entry.name !== e.name) {
          r = await u.get('api/preview?' + u.q([...this.levelQuery(), ['name', e.name], ...this.rawQuery()]));
        }
        if (seq !== this._seq) return;
        this.cur = r;
        if (r.recon && r.recon.state === 'running') setTimeout(() => { if (seq === this._seq) this.reload(seq); }, 800);
      } catch (err) {
        if (seq === this._seq) this.cur = { entry: e, kind: 'binary', err: String(err.message || err) };
      } finally { if (seq === this._seq) this.loading = false; }
    },

    async fullDownload() {
      if (!this.cur) return;
      try {
        const r = await fetch('api/fulldownload?' + u.q([...this.levelQuery(), ['name', this.cur.entry.name]]), { method: 'POST' });
        if (!r.ok) throw new Error((await r.text()).trim());
      } catch (e) { this.note = String(e.message || e); return; }
      await this.reload();
    },

    async select(e) {
      // A double click selects twice before it opens.
      if (e.name === this.sel && (this.loading || (this.cur && !this.cur.err))) return;
      this.sel = e.name;
      await this.reload();
    },
    async open(e) {
      if (!e.openable && !e.dir) return;
      const seq = ++this._seq;
      this.loading = true;
      let got;
      try {
        got = await this.askLevel([...this.path, e.name], '');
      } catch (err) {
        // Opening may turn out to be nothing (a file on disk that carve does not open).
        if (seq !== this._seq) return;
        this.sel = e.name;
        await this.reload();
        if (this.sel === e.name) this.note = String(err.message || err);
        return;
      }
      if (seq === this._seq) await this.enter(e.name, got);
    },

    rawUrl(download) {
      if (!this.cur) return '#';
      return 'api/raw?' + u.q([...this.levelQuery(), ['name', this.cur.entry.name], ...(download ? [['download', '1']] : [])]);
    },
    preview() { return this.cur ? u.previewHTML(this.cur, (d) => this.rawUrl(d)) : ''; },

    // ---- formatting ----
    // levelQuery override: --match/--grep ride on every api/level, api/preview and
    // api/raw request, same as the path, so the server applies them to whichever
    // level is being asked for (see browseServer.source).
    levelQuery(path = this.path) {
      const q = path.map((p) => ['p', p]);
      if (this.match) q.push(['match', this.match]);
      if (this.grep) q.push(['grep', this.grep]);
      return q;
    },
    rawQuery() { return this.pretty ? [] : [['raw', '1']]; },
    // filterChanged debounces typing in either box, then reloads under the new
    // filters; a bad regex comes back as an error from the server, shown by the
    // inputs rather than in the page's general error line.
    filterChanged() {
      clearTimeout(this._filterTimer);
      this._filterTimer = setTimeout(async () => {
        this.filtering = true;
        await this.loadLevel();
        if (this.error) { this.filterError = this.error; this.error = ''; }
        else { this.filterError = ''; }
        this.filtering = false;
      }, 350);
    },

    trim: u.trim,
    size: u.size,
    kind(e) { return e.dir ? 'dir' : e.container ? 'container' : e.image ? 'image' : e.text ? 'text' : 'file'; },
    glyph(e) { return e.dir ? '/' : e.container ? '▸' : e.image ? '▣' : e.text ? '¶' : '·'; },
  };
}
