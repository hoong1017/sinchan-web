"""Vercel Flask entrypoint for the integrated Sinchan Shop customer portal."""
from flask import redirect, render_template, url_for
from api_test_app import app


@app.route("/")
def home():
    return redirect(url_for("dashboard"), code=302)


@app.route("/help")
def dashboard():
    return render_template("dashboard.html")


@app.route("/telegram")
def telegram():
    return render_template("telegram.html")


@app.route("/community")
def community():
    return redirect("/telegram", code=302)


@app.route("/tutorial/<kind>")
def tutorial(kind):
    tutorials = {
        "signin": {
            "kind": "signin",
            "eyebrow": "SIGN-IN CODE GUIDE",
            "title": "How to get your Sign-In Code",
            "description": "Follow these steps in Netflix, then return to Code Center to retrieve the 4-digit code.",
            "video_url": None,
            "image": "assets/tutorial.webp",
            "steps": [
                "On the Netflix sign-in screen, enter the account email and click Continue.",
                "When Netflix says it sent a code to your email, click Get Help.",
                "Choose Use password instead if that option appears.",
                "Return to Code Center, choose Sign-In Code, enter the account email and password, then click Get Latest Code.",
            ],
            "code_url": "/get-code?type=signin",
            "code_label": "Open Sign-In Code",
        },
        "verification": {
            "kind": "verification",
            "eyebrow": "VERIFICATION CODE GUIDE",
            "title": "How to get your Verification Code",
            "description": "Request the verification email from Netflix first, then retrieve the latest 6-digit code here.",
            "video_url": "https://youtu.be/-lOwq5io6fs",
            "image": None,
            "steps": [
                "On Netflix, choose the option to send an email verification code.",
                "Keep the Netflix page open while the email is being sent.",
                "Open Code Center and select Verification Code.",
                "Enter the account email and password, then click Get Latest Code. The page will only display a valid 6-digit Verification Code.",
            ],
            "code_url": "/get-code?type=verification",
            "code_label": "Open Verification Code",
        },
        "household": {
            "kind": "household",
            "eyebrow": "HOUSEHOLD CODE GUIDE",
            "title": "How to get your Household Code",
            "description": "Start the household verification process on Netflix before requesting the code.",
            "video_url": "https://youtu.be/C3di7jPAqjk",
            "image": None,
            "steps": [
                "Open Netflix and start the Household verification process.",
                "Choose the option to send the household email or verification link.",
                "Open Code Center and select Household Code.",
                "Enter the account email and password, then click Get Latest Code.",
                "Use the returned code on the Netflix screen before the request expires.",
            ],
            "code_url": "/get-code?type=2",
            "code_label": "Open Household Code",
        },
    }
    data = tutorials.get(kind)
    if not data:
        return redirect(url_for("dashboard"), code=302)
    return render_template("tutorial.html", tutorial=data)


@app.route("/verify")
def legacy_verify():
    return redirect("/get-code?type=verification", code=302)


@app.route("/household")
def legacy_household():
    return redirect("/get-code?type=2", code=302)


if __name__ == "__main__":
    import os
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5056")), debug=False)
