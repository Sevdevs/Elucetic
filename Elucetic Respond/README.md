# Elucetic Respond

Handle a security incident step by step, and keep a record that holds up afterwards.
Part of the Elucetic Platform; opens at http://127.0.0.1:8775/.

- **The queue**: every incident has an owner, a status (new, active, waiting, closed), a
  priority and a clock. Late ones come first. The targets (how soon to take one and to solve
  it) are under Settings; a manager sets them. Junior analysts hand high and critical ones on.
- **One case across the apps**: alerts from Watch, findings and scans from Offense and cases from
  Forensics can be part of an incident, and go into its report. Only pages of those apps on
  this PC can be linked, and only when you say so.
- **Incidents** follow five phases: understand, contain, remove, recover, learn (the usual
  order, as in NIST SP 800-61 and the SANS steps). Each kind of incident has its own steps,
  and every step says why it matters.
- **Practice** has made-up incidents for people who are learning.
- **Timeline**: every note and change, with who and when. Each line is sealed with a hash of
  the line before it, so an edit in the file afterwards shows. It can't stop someone with
  access to this PC from rewriting the whole file.
- **Who to tell**: breach reporting rules per country, with a clock where the law gives a
  fixed number of hours. A guide, not legal advice.
- **Report**: print, save as PDF, or save as Markdown.
- **From Watch**: "Open in Respond" in an alert leaves a file in `respond-data/inbox`, which
  becomes an incident with the alert's log lines and addresses already filled in. Another alert
  about the same device within a day joins it.

## Adding to it

No programming needed, only a rebuild:

- `countries.json`: one entry per country. `hours` only when the law gives a fixed number;
  `checked` is the day somebody last compared it with the authority's own page.
- `playbooks.json`: the kinds of incident, their steps with reasons, and practice incidents.

`go test ./...` checks both files for mistakes.

## Safety

The page listens on 127.0.0.1 only, with the same token and checks as the other apps.
Incidents are JSON files in `respond-data/incidents`, not encrypted: they are as private as
this Windows account. Real incidents can't be deleted from the app.

## Build

The code is in `source/`. Run these there:

    python3 "../../Elucetic Launcher/make_resources.py" 0.6.2 --product "Elucetic Respond" --filename EluceticRespond.exe --description "Elucetic Respond: incidents" --out .
    go test ./...
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=0.6.2" -o ../EluceticRespond.exe .

The bars at the top, colours, icons and fonts in `source/shell/` are shared by every Elucetic app. Change them in
`Elucetic Home/site/shell` and copy them here; `go test` fails if the copies differ.

**Sign-in.** When it is on (Home, Settings, People), `source/gate.go` stands before every page and call. It asks Home
who sent the request, and sends strangers to the sign-in page. If Home doesn't answer, the app stays locked. The same
file is in Watch, Respond, Console and Vault; a test fails if a copy differs.
