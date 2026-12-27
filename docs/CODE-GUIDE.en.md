# Code Guide (English)

Seven source files become one HTML file. No libraries, and the only build tool is Node.

```
template.html        the shell, with three placeholders
styles.css           all styling (dark theme plus the sandbox)
core.js              the engine: language, routing, index, station chrome
stations/*.js        one file per station
build.mjs            merges everything into Cybersecurity-Lab.html
README.md            the reader-facing guide
SOURCES.md           per-station sources and simplifications
```

---

## 1) `template.html` — the shell

Plain HTML with three comment placeholders: `/*{{STYLES}}*/`, `/*{{CORE}}*/`, `/*{{STATIONS}}*/`.
`build.mjs` replaces each with its file's contents. There is no external `<link>` or `<script src>`:
that is the condition for "one file that runs offline".

## 2) `build.mjs` — the build

1. Reads every `stations/station-NNN-*.js` and sorts them alphabetically, so numbering stays in order.
2. **Safety guard:** if any station contains an unescaped `</script>`, the build stops and prints the file name.
   That tag closes the script element in the browser and the rest of the code becomes page text. To write it
   inside a string, write `<\/script>`.
3. Replaces the placeholders with a function (`() => ...`), not a replacement string, so sequences such as `$&`
   in the code are not interpreted.
4. Writes `Cybersecurity-Lab.html` and prints the station count and file size.

## 3) `core.js` — the engine

### Language
`SEC.lang` resolves in order: `?lang=ar|en` in the URL, then `localStorage['cyberlab.lang']`, then Arabic.
`SEC.t(ar, en)` returns the current language; `SEC.pick({ar, en})` does the same for text objects. Every string
in a station is written as `{ar, en}`. Choosing a language stores it and re-renders.

### Routing
The URL is the state: `#/` is the index, `#/s12` is station 12. `render()` rebuilds the page and calls
`initStation()`, which builds the sandbox. Arrow keys navigate; they are ignored inside text inputs.

### Index
Text search (title, description, English and Arabic, ATT&CK id), eight category chips, and a shown/total
counter. Filtering only toggles `display:none`; nothing is rebuilt.

### The station frame: `buildArena(host, spec)`
This is the heart of the project. From a station description it builds:

| Part | What it does |
|------|--------------|
| Target bar | the dummy's name, URL and the "dummy target" tag |
| Payload row | a text field plus ready-made payloads (when the station has `payload`) |
| Slider / choice | when the station has `knob` or `choice` |
| Run button + defence switch | the switch flips `state.defended` and re-runs |
| Verdict banner | red "the attack worked" / green "the attack failed — the control stopped it" |
| Run chips | the last undefended result and the last defended result, side by side |
| Display unit | request / response / log / state lines, revealed one by one |
| State table | key/value rows returned by `run()` |
| Number tiles | values updated on every run |

`run()` is called twice in normal use: once with the switch off, once with it on. Both outcomes are kept in
`last.off` and `last.on` so the chips can show the comparison.

### Revealing lines
`reveal()` appends lines 45 ms apart and registers every timer in `cleanups`, so a fast second click or a
station change cancels the old animation. `runToken` stops a stale run from continuing.

### Text direction
Technical lines are always `direction:ltr`, because they are requests, logs and file paths. Only the `note`
line follows the interface language, and it is the one place where explanation is written in the learner's
language.

---

## 4) Station contract

```js
SEC.define({
  num: 1,                    // sets the order in the rail
  cat: 'web',                // one of the eight categories in SEC.CATS
  icon: SEC.ICON.web,
  title: { ar: '…', en: '…' },
  subtitle: { ar: '…', en: '…' },
  card: { ar: '…', en: '…' },       // index card text
  fact: { ar: '…', en: '…' },       // the idea
  tryThis: { ar: '…', en: '…' },
  takeaway: { ar: '…', en: '…' },   // the control, in one line
  source: { label: '…', url: '…' },
  mitre: 'T1190',                   // optional
  target: { name: {ar,en}, url, stack: {ar,en}, holds: {ar,en} },
  control: { name: {ar,en}, layer: {ar,en}, how: {ar,en} },
  payload: { label: {ar,en}, value: '…', presets: [{ label: {ar,en}, value }] },
  knob: { label: {ar,en}, min, max, step, value, format(v) },        // optional
  choice: { label: {ar,en}, options: [{ label: {ar,en}, value }] },  // optional
  metrics: [{ key: 'rows', label: {ar,en}, unit: {ar,en} }],
  run: function (p) {
    // p = { payload, defended, knob, choice }
    return {
      lines: [{ k: 'req'|'res'|'log'|'state'|'note', t: '…' }],
      verdict: { ok: true|false, text: { ar: '…', en: '…' } },
      state: [{ k: '…', v: '…' }],        // optional
      metrics: { rows: '1', role: 'admin' }
    };
  }
});
```

### Rules every new station follows
1. **Technical lines are English only** (`req` / `res` / `log` / `state`). Explanation goes in a `note` line
   as an `{ar, en}` object.
2. **`verdict.text`, `takeaway`, `fact` are bilingual objects**, never a single string.
3. **Prose HTML:** if the text contains characters such as `<div>` or `<script>`, write `&lt;div&gt;`, or the
   browser renders real elements. Long code sits inside `<code>…</code>`.
4. **`</script>` must be escaped** as `<\/script>`.
5. **No network:** no `fetch`, no `new Image()`, no `XMLHttpRequest`, no external links. Everything is text.
6. **Numbers** are computed in `run()` from the formula shown, or taken from a source listed in `SOURCES.md`.
7. **Always a dummy target**, with reserved documentation domains (`example`, `example.com`).

---

## 5) Adding a station

1. Create `stations/station-101-short-name.js`.
2. Write `SEC.define({...})` against the contract above.
3. Run `node build.mjs` and open `#/s101`.
4. Add its row to `README.md` and its entry to `SOURCES.md`.
5. Take a screenshot of the station (one Arabic, one English if English changed) and inspect it yourself.

## 6) Changing the look

All colours are variables at the top of `styles.css` (`--teal` request, `--amber` log, `--violet` state,
`--red` successful attack, `--green` the control). Change the variable, not the rule.

## 7) Documentation screenshots

```bash
google-chrome --headless=new --window-size=1280,1500 --virtual-time-budget=5000 \
  --screenshot=shot.png "file:///…/Cybersecurity-Lab.html?lang=en&auto=attack#/s9"
```

`auto=attack` runs the attack; `auto=defence` turns the defence on and runs it. Same button, no private path.
