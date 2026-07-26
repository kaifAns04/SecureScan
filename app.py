from flask import Flask, render_template, request
from scanner import scan_website

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":

        url = request.form.get("url")

        # Automatically add https:// if missing
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url

        result = scan_website(url)

        print("\n========== SCAN RESULT ==========")
        print(result)
        print("================================\n")

        return render_template(
            "result.html",
            result=result
        )

    return render_template("index.html")


if __name__ == "__main__":
    app.run(debug=True)