# Elucetic Home

The page you land on when you open Elucetic (http://127.0.0.1:8760). Since Elucetic
1.1 it is served by Elucetic.exe itself (the Elucetic control centre, which runs in
the background while Elucetic is running), not by a Docker container, so it opens
the moment you double-click Elucetic.exe and shows each app coming online.

- `site/index.html`: the page. **Overview** says how things are in one sentence, with numbers,
  alerts, devices and work from the other apps. **Collect** runs Elucetic Collect on this PC with
  your answers, or prepares a USB drive for another PC. **Settings** has:
  - General: the apps, and **Stop Elucetic**, which stops every app and closes Elucetic.
  - Customise: eight setups (Security centre, which is the standard one, Full, Minimalistic, Focus, Classic, Daylight, Original, Windows), which say what is on the screen and
    how much of it; ten themes, which are only colours; numbers and graphs on or off, the accent
    colour (four ready ones, or your own from a colour wheel), row height and text size. Every setup goes with every theme. They count for every app
    and are kept in two cookies, because cookies are shared by everything on 127.0.0.1.
  - People: who works here and what their job is (junior analyst, senior analyst, manager,
    administrator), kept in `people.json`. Watch and Respond go by it. The table under it says which apps each job
    may open; with sign-in on, every app checks that itself. Until sign-in is
    on it isn't a lock: anyone at this PC can choose who they are.
  - Sign-in (under People; off until an administrator turns it on): everybody gets their own name and
    password, and every app asks Home who is there. A password an administrator makes works once; then
    its owner chooses their own. Five wrong tries cost a wait of 30 seconds, doubling up to 15 minutes.
  - Your account: signing out, your password, and two-step sign-in with a code from your phone.
    Elucetic signs you out after 30 minutes without moving or typing, after 12 hours, and when it stops.
  - Updates, Activity (what Elucetic is doing and any problems) and About.
- `site/scene.js`: the view of the Daylight setup and its opening, which plays once each time
  Elucetic starts; a click or a key skips it.
- `site/welcome.js`: the moving sky of the Original setup and its opening. Choosing that setup also
  chooses the Violet theme, and the Windows setup chooses Windows dark or light, as Windows itself is
  set; leaving them gives back the theme from before.
- `site/shell/`: the master copy of the look every app shares. `look.css` has the colours of
  each theme and how things look; `look.js` sets the theme and makes the bar of apps and the
  search box (Ctrl+K searches, Alt+W goes Home, Alt+1 to Alt+9 to an app); `shell.css` and
  `shell.js` are the frame of the native apps. Copy a change to `source/shell/` of Watch, Respond,
  Vault and Console and to `frontend/shell/` of Offense and Forensics; the native apps' tests
  fail if a copy differs. The font is Inter Tight; the
  Daylight setup has Bricolage Grotesque and Instrument Sans, and the Original setup has Inter. All are under the Open Font License.
- An app can say one line about itself with its health check: `line` ("9 alerts to look at")
  and `need` (true: somebody should look now).
- `/brief` in Watch, Respond, Forensics and Offense is what the Overview shows about them, and
  with `?q=` what the search finds. The control centre asks for it; pages are refused. The Vault
  has none, so nothing outside it can learn what it holds.
- `logs/elucetic.log`: what the control centre did (starting, stopping, problems).
- To add an app: give its folder an `elucetic-app.json` (copy one from Elucetic
  Forensics). Apps come in three kinds (`kind`): Docker apps (the default),
  native Windows programs started in the background (Elucetic Console), and tools
  you run yourself (Elucetic Collect).

**Forgot the only administrator's password?** Stop Elucetic, delete `accounts.json` in this folder and start it again:
sign-in is off, and nothing else is lost. It shows what sign-in is not: a lock on the files. Whoever can open this
Windows account can read or delete them, so lock Windows as well. `accounts.json` holds no passwords, only what is
needed to check one (PBKDF2-SHA256, 600,000 rounds), but also the keys of two-step sign-in: don't share it.

Safety: the control centre listens on 127.0.0.1 only and refuses requests
addressed to any other host name. Every action needs the page's own token and
comes only from this page's origin; the app list and search used by the bar of apps are open
only to the Elucetic apps' own addresses.
