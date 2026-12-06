"""Small allowlist: registered domains of the Chrome UX Report top-1000 origins.

Domains where anyone can publish content (site builders, cloud hosting, file
sharing, forms) are excluded, because phishers host pages there. A few
well-known first-party login hosts on those domains are added by full host name.

Usage: python scripts/build_allowlist.py data/raw/crux/current.csv.gz models/allowlist.txt
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishguard.features import parse_url  # noqa: E402

USER_CONTENT = {
    "google.com", "googleusercontent.com", "blogspot.com", "appspot.com", "web.app",
    "firebaseapp.com", "github.io", "githubusercontent.com", "gitlab.io", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "herokuapp.com", "glitch.me", "repl.co",
    "weebly.com", "wixsite.com", "wix.com", "squarespace.com", "webflow.io", "carrd.co",
    "sharepoint.com", "onedrive.live.com", "live.com", "1drv.ms", "dropbox.com",
    "box.com", "wetransfer.com", "notion.site", "notion.so", "canva.com", "medium.com",
    "wordpress.com", "tumblr.com", "000webhostapp.com", "ngrok.io", "ngrok-free.app",
    "forms.gle", "typeform.com", "jotform.com", "linktr.ee", "bit.ly", "t.co",
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net", "ipfs.io",
    "telegra.ph", "pastebin.com", "discord.gg", "discord.com", "my.site.com",
    "translate.goog", "r2.dev", "blob.core.windows.net", "framer.app", "godaddysites.com",
}
EXTRA_HOSTS = ["www.google.com", "accounts.google.com", "mail.google.com", "login.live.com",
               "login.microsoftonline.com", "outlook.live.com", "www.dropbox.com"]


def main(crux_path: str, out: str) -> None:
    crux = pd.read_csv(crux_path)
    top = crux[crux["rank"] <= 1000]["origin"]
    doms = sorted({parse_url(o).registered_domain for o in top} - USER_CONTENT)
    with open(out, "w") as f:
        f.write("# PhishGuard allowlist: CrUX top-1000 registered domains minus user-content hosts\n")
        for d in doms + EXTRA_HOSTS:
            f.write(d + "\n")
    print(f"wrote {len(doms) + len(EXTRA_HOSTS)} entries to {out}")


if __name__ == "__main__":
    main(*(sys.argv[1:3] if len(sys.argv) >= 3 else ("data/raw/crux/current.csv.gz", "models/allowlist.txt")))
