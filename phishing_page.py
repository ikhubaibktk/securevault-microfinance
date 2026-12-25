"""CONSENTED LAB EXERCISE ONLY. Records who clicked or submitted. The password is never read or stored."""
import time
from flask import Flask, request

app = Flask(__name__)
# Only these three consenting participants may be sent a link.
# Each person gets a unique URL (/khubaib, /aliabbasi, /ahmed) so the
# results file can attribute clicks/submissions per participant.
TEAM = {"khubaib", "aliabbasi", "ahmed"}


def record(who, what):
    # Log only the event (clicked/submitted). The typed password is
    # never read from the form and never stored.
    if who in TEAM:
        with open("phishing_results.txt", "a") as f:
            f.write(f"{time.strftime('%F %T')} {who} {what}\n")


@app.route("/<who>", methods=["GET", "POST"])
def page(who):
    # GET  = participant opened the link  -> record "clicked"
    # POST = participant submitted form   -> record "submitted", then debrief
    if request.method == "POST":
        record(who, "submitted")
        return ("<h2>This was a phishing exercise.</h2><p>Your password was not saved. "
                "Check the address bar and report unexpected emails.</p>")
    record(who, "clicked")
    return ("<h3>Training exercise: password expired</h3><form method=post>"
            "<input placeholder=Username><br><input type=password placeholder='Type any fake password'>"
            "<br><button>Renew</button></form>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
