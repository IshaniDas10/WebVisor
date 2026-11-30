from flask import Flask, render_template, request, jsonify

from scanner.scan_engine import run_full_scan


app = Flask(__name__)


# ----------------------------------
# Homepage
# ----------------------------------

@app.route("/", methods=["GET"])
def home():

    return render_template("index.html")


# ----------------------------------
# Run website security scan
# ----------------------------------

@app.route("/scan", methods=["POST"])
def scan():

    target_url = request.form.get("url", "").strip()

    # Basic input validation
    if not target_url:

        return render_template(
            "index.html",
            error="Please enter a website URL."
        )

    # Run the complete WebVisor scan
    results = run_full_scan(target_url)

    # Handle scan errors
    if "error" in results:

        return render_template(
            "index.html",
            error=results["error"],
            target_url=target_url
        )

    # Display results
    return render_template(
        "results.html",
        report=results
    )

# ----------------------------------
# React API - Run website security scan
# ----------------------------------

@app.route("/api/scan", methods=["POST"])
def api_scan():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "Invalid JSON request."
        }), 400

    target_url = data.get("url", "")

    if not isinstance(target_url, str) or not target_url.strip():
        return jsonify({
            "error": "Please enter a website URL."
        }), 400

    target_url = target_url.strip()

    try:
        results = run_full_scan(target_url)

        if "error" in results:
            return jsonify(results), 400

        return jsonify(results), 200

    except Exception:
        app.logger.exception("Unexpected error during WebVisor scan")

        return jsonify({
            "error": "An unexpected error occurred while scanning."
        }), 500


# ----------------------------------
# API health check
# ----------------------------------

@app.route("/api/health", methods=["GET"])
def api_health():

    return jsonify({
        "status": "online",
        "application": "WebVisor API"
    }), 200  

# ----------------------------------
# Custom 404 page
# ----------------------------------

@app.errorhandler(404)
def page_not_found(error):

    return render_template("404.html"), 404


# ----------------------------------
# Start Flask application
# ----------------------------------

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )
