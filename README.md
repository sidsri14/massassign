# massassign

Audit model code for the shapes behind mass assignment: raw request
bodies bound straight into creates, updates, constructions, assigns,
spreads, and aliases — including client-settable privilege fields.

## Run

Node 20+, no dependencies:

```sh
node bin/massassign.js check <file>
node bin/massassign.js check <file> --json --fail-on-high
node bin/massassign.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| A001 | high | `create(req.body)` |
| A002 | high | `update...(..., req.body)` |
| A003 | high | `role`/`admin`/`permissions` read from `req.body` |
| A004 | medium | `new Model(req.body)` |
| A005 | medium | `Object.assign(target, req.body)` |
| A006 | medium | `{...req.body}` inside a create/update/save call |
| A007 | low | `x = req.body` wholesale alias |
| A008 | low | file declares itself an example |

`pick` / `allowlist` / `fillable` / `guarded` / `permit` vocabulary,
`#`/`//` comments, and `massassign:ignore` exempt the matching rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/massassign.js check examples/sloppy.js
score=78 high=2 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (allowlisted
binding stays silent, commented lines stay silent), multi-finding
aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no model boots, no database is
  touched, no request is sent.
- Cannot verify that a downstream schema strips unknown keys, or what
  the ORM's guarded list already blocks.
- A clean report means no obvious mass-assignment shape, not "binding
  is safe".

## License

MIT
