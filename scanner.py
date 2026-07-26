import requests
import time

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]


def check_file(url, filename):
    try:
        r = requests.get(f"{url.rstrip('/')}/{filename}", timeout=5)
        return r.status_code == 200
    except:
        return False


def scan_website(url):
    try:

        start = time.time()

        response = requests.get(url, timeout=10)

        end = time.time()

        response_time = round((end - start) * 1000, 2)

        headers_result = {}
        recommendations = []
        score = 0

        weights = {
            "Content-Security-Policy": 20,
            "Strict-Transport-Security": 15,
            "X-Frame-Options": 10,
            "X-Content-Type-Options": 10,
            "Referrer-Policy": 10,
            "Permissions-Policy": 5
        }

        for header in SECURITY_HEADERS:

            if header in response.headers:
                headers_result[header] = "Present ✅"
                score += weights[header]

            else:
                headers_result[header] = "Missing ❌"
                recommendations.append(f"Enable {header}")

        # HTTPS Check
        https_enabled = url.startswith("https://")

        if https_enabled:
            score += 20
        else:
            recommendations.append("Use HTTPS")

        # robots.txt
        robots = check_file(url, "robots.txt")

        if robots:
            score += 5
        else:
            recommendations.append("Add robots.txt")

        # security.txt
        security = check_file(url, ".well-known/security.txt")

        if security:
            score += 5
        else:
            recommendations.append("Add security.txt")

        # Risk Level
        if score >= 80:
            risk = "🟢 Low"

        elif score >= 50:
            risk = "🟡 Medium"

        else:
            risk = "🔴 High"

        return {

            "url": url,

            "status": response.status_code,

            "score": score,

            "risk": risk,

            "headers": headers_result,

            "response_time": response_time,

            "server": response.headers.get("Server", "Hidden"),

            "https": https_enabled,

            "robots": robots,

            "security": security,

            "recommendations": recommendations

        }

    except Exception as e:

       return {
    "url": url,
    "status": response.status_code,
    "score": score,
    "risk": risk,
    "headers": headers_result,
    "response_time": response_time,
    "server": response.headers.get("Server", "Hidden"),
    "https": https_enabled,
    "robots": robots,
    "security": security,
    "recommendations": recommendations
}