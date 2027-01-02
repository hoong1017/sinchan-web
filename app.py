"""Vercel Flask entrypoint for the integrated Sinchan Shop customer portal."""
from flask import redirect, render_template, url_for
from api_test_app import app
from gmail_manager import bp as gmail_bp

app.register_blueprint(gmail_bp)


@app.route("/")
def home():
    return redirect(url_for("dashboard"), code=302)


@app.route("/help")
def dashboard():
    return render_template("dashboard.html")


@app.route("/privacy")
def privacy_policy():
    """Public privacy policy for Google OAuth/Gmail data access."""
    return render_template("privacy.html")


@app.route("/pass")
def password_guide():
    return render_template("password_guide.html")


@app.route("/telegram")
def telegram():
    return render_template("telegram.html")


@app.route("/community")
def community():
    return redirect("/telegram", code=302)


@app.route("/tutorial/<kind>")
def tutorial(kind):
    kind = {"v": "verification", "s": "signin", "h": "household"}.get(kind, kind)
    tutorials = {
        "signin": {
            "kind": "signin",
            "eyebrow": "SIGN-IN CODE GUIDE",
            "title": "How to get your Sign-In Code",
            "description": "Follow these steps in Netflix, then return to Code Center to retrieve the 4-digit code.",
            "video_url": "https://www.youtube.com/watch?v=N11CdhpSPVI",
            "image": None,
            "steps": [
                "Tekan Use a Sign in code / Guna kod daftar masuk kat Netflix.",
                "Tekan Send Code.",
                "Masuk Sign-In Code Website (Tekan Button Bawah).",
                "Tekan Get Sign In Code.",
                "Masukkan email dan password, kemudian ambik code yang keluar."
            ],
            "code_url": "/get-code?type=signin",
            "code_label": "Get Sign-In Code",
            "video_id": "N11CdhpSPVI"
        },
        "verification": {
            "kind": "verification",
            "eyebrow": "VERIFICATION CODE GUIDE",
            "title": "How to get your Verification Code",
            "description": "Request the verification email from Netflix first, then retrieve the latest 6-digit code here.",
            "video_url": "https://www.youtube.com/watch?v=tm2U_4KqJe4",
            "image": None,
            "steps": [
                "Tekan Email a code dalam Netflix.",
                "Masuk Verification Code Website (Tekan Button Bawah).",
                "Tekan Get Verification Code.",
                "Masukkan email dan password, kemudian ambik code yang keluar."
            ],
            "code_url": "/get-code?type=verification",
            "code_label": "Get Verification Code",
            "video_id": "tm2U_4KqJe4"
        },
        "household": {
            "kind": "household",
            "eyebrow": "HOUSEHOLD CODE GUIDE",
            "title": "How to get your Household Code",
            "description": "Start the household verification process on Netflix before requesting the code.",
            "video_url": None,
            "image": "assets/household-guide.webp",
            "steps": [
                "Tekan Send Email dalam Netflix (RUJUK GAMBAR TEPI).",
                "Masuk Household Web (Tekan Button Bawah).",
                "Enter the account email and password, then click Get Latest Code.",
                "Tunggu sebentar, kemudian ambik code yang keluar."
            ],
            "code_url": "/get-code?type=2",
            "code_label": "Get Household Code",
            "video_id": None
        }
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
