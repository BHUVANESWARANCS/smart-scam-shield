from flask import Flask, render_template, request
from scam_detector import detect_scam

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    score = 0
    reasons = []

    mobile = ""
    message = ""
    url = ""

    if request.method == "POST":

        mobile = request.form.get("mobile", "")
        message = request.form.get("message", "")
        url = request.form.get("url", "")

        result, score, reasons = detect_scam(
            mobile,
            message,
            url
        )

    return render_template(
        "index.html",
        result=result,
        score=score,
        reasons=reasons,
        mobile=mobile,
        message=message,
        url=url
    )


if __name__ == "__main__":
    app.run(debug=True)