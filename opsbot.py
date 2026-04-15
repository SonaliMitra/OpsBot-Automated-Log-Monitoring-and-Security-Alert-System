import streamlit as st
import os
import datetime
import pandas as pd
import matplotlib.pyplot as plt
import requests

# -----------------------------
# Process uploaded large file
# -----------------------------
def process_large_file(uploaded_file):
    counts = {"ERROR": 0, "CRITICAL": 0, "FAILED LOGIN": 0}
    filtered_lines = []
    total_logs = 0

    try:
        for line in uploaded_file:
            line = line.decode("utf-8", errors="ignore").strip()
            total_logs += 1

            line_upper = line.upper()

            if "ERROR" in line_upper:
                filtered_lines.append(line)
                counts["ERROR"] += 1
            elif "CRITICAL" in line_upper:
                filtered_lines.append(line)
                counts["CRITICAL"] += 1
            elif "FAILED LOGIN" in line_upper:
                filtered_lines.append(line)
                counts["FAILED LOGIN"] += 1

        return filtered_lines, counts, total_logs

    except Exception as e:
        st.error(f"Error processing file: {e}")
        return None, None, 0


# -----------------------------
# Fetch logs from GitHub URL
# -----------------------------
def fetch_logs_from_url(url):
    counts = {"ERROR": 0, "CRITICAL": 0, "FAILED LOGIN": 0}
    filtered_lines = []
    total_logs = 0

    try:
        response = requests.get(url, stream=True)
        response.raise_for_status()

        for line in response.iter_lines():
            if line:
                decoded_line = line.decode("utf-8", errors="ignore").strip()
                total_logs += 1

                line_upper = decoded_line.upper()

                if "ERROR" in line_upper:
                    filtered_lines.append(decoded_line)
                    counts["ERROR"] += 1
                elif "CRITICAL" in line_upper:
                    filtered_lines.append(decoded_line)
                    counts["CRITICAL"] += 1
                elif "FAILED LOGIN" in line_upper:
                    filtered_lines.append(decoded_line)
                    counts["FAILED LOGIN"] += 1

        st.success(f"Loaded {total_logs} lines from GitHub.")
        return filtered_lines, counts, total_logs

    except Exception as e:
        st.error(f"Error fetching file: {e}")
        return None, None, 0


# -----------------------------
# Generate report file
# -----------------------------
def generate_report(filtered_lines):
    current_date = datetime.date.today().strftime("%Y-%m-%d")
    filename = f"security_alert_{current_date}.txt"

    content = "SECURITY ALERT LOGS\n"
    content += "=" * 30 + "\n\n"
    content += "\n".join(filtered_lines)

    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(content)

        file_size = os.path.getsize(filename)
        st.info(f"Report saved: {filename} ({file_size} bytes)")
        return content, filename

    except Exception as e:
        st.error(f"Error saving report: {e}")
        return content, None


# -----------------------------
# Main App
# -----------------------------
def main():
    st.set_page_config(page_title="OpsBot", layout="centered")

    st.title("OpsBot Security Monitor")
    st.markdown("Analyze logs and detect security alerts")

    st.subheader("Input Method")
    option = st.radio("Choose input type:", ["Upload File", "GitHub URL"])

    uploaded_file = None
    url = None

    if option == "Upload File":
        uploaded_file = st.file_uploader("Upload Log File", type=["log", "txt"])

    else:
        url = st.text_input("Enter GitHub RAW file URL")

    if st.button("Analyze Logs"):

        if option == "Upload File":
            if uploaded_file is None:
                st.warning("Please upload a file.")
                return

            with st.spinner("Processing large file..."):
                filtered_lines, counts, total_logs = process_large_file(uploaded_file)

        else:
            if not url:
                st.warning("Please enter a valid URL.")
                return

            with st.spinner("Fetching and processing logs..."):
                filtered_lines, counts, total_logs = fetch_logs_from_url(url)

        if filtered_lines is None:
            return

        alerts = sum(counts.values())

        # -----------------------------
        # Dashboard Metrics
        # -----------------------------
        st.subheader("Analysis Results")

        col1, col2, col3 = st.columns(3)
        col1.metric("Total Logs", total_logs)
        col2.metric("Alerts Found", alerts)
        col3.metric("Types Detected", len([c for c in counts.values() if c > 0]))

        # -----------------------------
        # Visualization
        # -----------------------------
        df = pd.DataFrame({
            "Type": list(counts.keys()),
            "Count": list(counts.values())
        })

        st.subheader("Alert Distribution (Bar Chart)")
        st.bar_chart(df.set_index("Type"))

        st.subheader("Alert Distribution (Pie Chart)")
        if df["Count"].sum() > 0:
            fig, ax = plt.subplots()
            ax.pie(df["Count"], labels=df["Type"], autopct='%1.1f%%')
            ax.set_title("Alert Distribution")
            st.pyplot(fig)
        else:
            st.info("No alert data available for pie chart.")

        # -----------------------------
        # Counts
        # -----------------------------
        st.subheader("Alert Counts")
        for k, v in counts.items():
            st.write(f"{k}: {v}")

        # -----------------------------
        # Color-coded logs
        # -----------------------------
        st.subheader("Filtered Logs")

        if filtered_lines:
            for line in filtered_lines:
                if "CRITICAL" in line.upper():
                    st.error(line)
                elif "ERROR" in line.upper():
                    st.warning(line)
                else:
                    st.info(line)
        else:
            st.success("No security alerts found.")

        # -----------------------------
        # Report Download
        # -----------------------------
        report_content, filename = generate_report(filtered_lines)

        if filename:
            st.download_button(
                label="Download Report",
                data=report_content,
                file_name=filename,
                mime="text/plain"
            )


if __name__ == "__main__":
    main()