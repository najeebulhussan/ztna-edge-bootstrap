"""Run the synthetic HTML report in the CI runner's headless Chrome."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import audit
import fleet
import history

# Exercise the exact generated UI with a synthetic fixture only.
TEST = """
<script>
(()=>{
 const test=flag=>{if(!flag)throw new Error("Dashboard assertion failed")};
 const id=x=>document.getElementById(x), count=()=>document.querySelectorAll('.node').length;
 test(count()===12 && id("score").textContent==="58%");
 test(document.documentElement.scrollWidth <= window.innerWidth);
 id("attention").click();
 test(count()===5);
 id("filter").value="drift";id("filter").dispatchEvent(new Event("change"));
 test(count()===2);
 id("search").value="lahore";id("search").dispatchEvent(new Event("input"));
 test(count()===1);
 id("node-lahore-02").click();
 test(id("detail-lahore-02").hidden===false);
 test(id("detail-lahore-02").querySelectorAll(".finding").length===8);
 document.querySelector("#queue button").click();
 test(id("detail-islamabad-01").hidden===false);
 document.body.dataset.result="passed";
})();
</script>
"""


HISTORY_TEST = """
<script>
(()=>{
 const expect=x=>{if(!x)throw new Error("History UI assertion failed")};
 const id=x=>document.getElementById(x), count=()=>id("list").children.length;
 expect(count()===8 && id("score").textContent==="58%");
 expect(document.documentElement.scrollWidth<=window.innerWidth);
 id("metrics").querySelector('[data-filter="open"]').click();
 expect(count()===3);
 id("list").querySelector("button").click();
 expect(id("detail").open && id("checks").children.length===9);
 id("checks").querySelector('[data-id="ingress"]').click();
 expect(id("feature").textContent.includes("Reopened"));
 id("close").click();
 id("servers").click();
 expect(count()===12);
 id("bars").children[7].click();
 expect(id("score").textContent==="92%");
 id("cycle").value="13";id("cycle").dispatchEvent(new Event("change"));
 expect(id("score").textContent==="58%");
 id("findings").click();
 id("filter").value="unverified";id("filter").dispatchEvent(new Event("change"));
 expect(count()===1 && id("list").textContent.includes("london-01"));
 document.body.dataset.result="passed";
})();
</script>
"""


def main():
    browser = os.environ.get("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium")
    if not browser:
        raise SystemExit("Provide a local headless Chrome executable with CHROME_BIN.")
    with TemporaryDirectory() as tmp:
        for kind, generator, tests in [("fleet", fleet.demo, TEST), ("history", history.demo, HISTORY_TEST)]:
            report = Path(tmp) / (kind + ".html")
            data = audit.render(generator(fleet.utc_now())).decode()
            report.write_text(data.replace("</body>", tests + "</body>"), encoding="utf-8")
            for width in (390, 1366):
                command = [browser, "--headless", "--disable-gpu", "--disable-background-networking",
                           "--no-first-run", "--user-data-dir=" + tmp + "/profile",
                           f"--window-size={width},900", "--dump-dom", report.as_uri()]
                result = subprocess.run(command, capture_output=True, timeout=45)
                if result.returncode or b'<body data-result="passed">' not in result.stdout:
                    print(result.stderr.decode(errors="replace")[-700:], file=sys.stderr)
                    raise SystemExit(f"Report interaction test failed at {width}px.")
                print(f"PASS   Chrome {kind} filters, details, layout and navigation at {width}px")


if __name__ == "__main__":
    main()
