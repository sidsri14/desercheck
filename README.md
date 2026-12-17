# desercheck

Audit code for the shapes behind insecure deserialization: Python `pickle`
/ `marshal` / `dill` / `jsonpickle`, PHP `unserialize()`, Java
`ObjectInputStream` / `readObject()`, Node-serialize `unserialize()`,
`shelve.open()`, pickle protocol magic bytes, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/desercheck.js check <file>
node bin/desercheck.js check <file> --json --fail-on-high
node bin/desercheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| U001 | high | `pickle.load(` / `pickle.loads(` |
| U002 | high | `unserialize(` (PHP-style, not `.unserialize(`) |
| U003 | high | `ObjectInputStream` / `.readObject(` / `readUnshared(` |
| U004 | high | `marshal.loads(` / `dill.load(` / `jsonpickle.decode(` / `jsonpickle.loads(` |
| U005 | medium | `.unserialize(` / `node-serialize` |
| U006 | medium | `shelve.open(` |
| U007 | low | `\x80\x04` / `\x80\x05` literal magic bytes |
| U008 | low | file declares itself an example |

`#`/`//`/`/*` comments and `desercheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/desercheck.js check examples/sloppy.py
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (plain JSON
stays silent, commented lines stay silent), multi-finding aggregation,
scoring and formatting.

## Limits

- Reads text with line-scoped regexes — nothing is deserialized, no
  object is constructed, no code is executed.
- Cannot track data flow across assignments, or what signing/allowlist
  checks already protect upstream.
- A clean report means no obvious insecure-deserialization shape, not
  "data is safe".

## License

MIT
