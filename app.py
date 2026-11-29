import streamlit as st
import pandas as pd
import re
import os
import plotly.express as px

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Cloud Log Monitoring System",
    page_icon="☁️",
    layout="wide"
)

# ==========================================
# CUSTOM DASHBOARD DESIGN
# ==========================================

st.title("☁️ Cloud-Based Server Log Monitoring")

st.subheader(
    "Server Log Analysis and Error Detection Dashboard"
)

st.caption("Real-time Server Log Monitoring and Security Analysis")

st.markdown("---")

# ==========================================
# CONFIGURATION
# ==========================================

LOG_FILE = "logs/access.log"

SUSPICIOUS_REQUEST_LIMIT = 20


# ==========================================
# LOAD AND PARSE APACHE LOGS
# ==========================================

def load_logs():

    data = []

    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()

    with open(LOG_FILE, "r", errors="replace") as file:

        for line in file:

            match = re.search(
                r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+HTTP/[^"]+"\s+(\d{3})',
                line
            )

            if match:

                data.append({
                    "IP Address": match.group(1),
                    "Time": match.group(2),
                    "Method": match.group(3),
                    "URL": match.group(4),
                    "Status": int(match.group(5))
                })

    return pd.DataFrame(data)


# ==========================================
# REFRESH BUTTON
# ==========================================

if st.button("🔄 Refresh Dashboard"):
    st.rerun()


# ==========================================
# MAIN DASHBOARD
# ==========================================

df = load_logs()

if not os.path.exists(LOG_FILE):

    st.error("Access log file not found!")

    st.info(
        "Copy your Apache access log into the logs folder."
    )

    st.code(
        "sudo cp /var/log/apache2/access.log "
        "~/Cloud-Log-Monitoring/logs/"
    )

elif df.empty:

    st.warning("No valid Apache log entries found.")

else:

    # ======================================
    # SERVER STATISTICS
    # ======================================

    total_requests = len(df)

    successful_requests = len(
        df[df["Status"].between(200, 299)]
    )

    failed_requests = len(
        df[df["Status"].between(400, 599)]
    )

    server_errors = len(
        df[df["Status"].between(500, 599)]
    )

    error_percentage = (
        failed_requests / total_requests
    ) * 100

    # ======================================
    # OVERVIEW METRICS
    # ======================================

    st.header("📊 Server Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Requests",
        total_requests
    )

    col2.metric(
        "Successful Requests",
        successful_requests
    )

    col3.metric(
        "Failed Requests",
        failed_requests
    )

    col4.metric(
        "Server Errors",
        server_errors
    )

    st.metric(
        "Error Percentage",
        f"{error_percentage:.2f}%"
    )

    st.markdown("---")

    # ======================================
    # HTTP STATUS ANALYSIS
    # ======================================

    st.header("📈 HTTP Status Analysis")

    status_counts = (
        df["Status"]
        .value_counts()
        .sort_index()
        .reset_index()
    )

    status_counts.columns = [
        "HTTP Status",
        "Requests"
    ]

    status_counts["HTTP Status"] = (
        status_counts["HTTP Status"].astype(str)
    )

    fig_status = px.bar(
        status_counts,
        x="HTTP Status",
        y="Requests",
        color="HTTP Status",
        text="Requests",
        title="HTTP Response Status Distribution"
    )

    st.plotly_chart(
        fig_status,
        use_container_width=True
    )

    st.markdown("---")

    # ======================================
    # FREQUENTLY ACCESSED URLS
    # ======================================

    st.header("🌐 Frequently Accessed Resources")

    url_counts = (
        df["URL"]
        .value_counts()
        .head(10)
        .reset_index()
    )

    url_counts.columns = [
        "URL",
        "Requests"
    ]

    fig_urls = px.bar(
        url_counts,
        x="URL",
        y="Requests",
        text="Requests",
        title="Top 10 Frequently Accessed URLs"
    )

    st.plotly_chart(
        fig_urls,
        use_container_width=True
    )

    st.markdown("---")

    # ======================================
    # SUSPICIOUS IP DETECTION
    # ======================================

    st.header("🚨 Suspicious IP Detection")

    st.write(
        "Identifying IP addresses generating more than "
        f"{SUSPICIOUS_REQUEST_LIMIT} requests."
    )

    ip_counts = df["IP Address"].value_counts()

    suspicious_ips = ip_counts[
        ip_counts > SUSPICIOUS_REQUEST_LIMIT
    ]

    if not suspicious_ips.empty:

        st.warning(
            "Potentially unusual request activity detected!"
        )

        suspicious_df = suspicious_ips.reset_index()

        suspicious_df.columns = [
            "IP Address",
            "Total Requests"
        ]

        st.dataframe(
            suspicious_df,
            use_container_width=True
        )

    else:

        st.success(
            "No IP addresses exceeded the request threshold."
        )

    st.caption(
        "This is a basic rule-based alert, not proof of malicious activity."
    )

    st.markdown("---")

    # ======================================
    # FAILED REQUEST ANALYSIS
    # ======================================

    st.header("❌ Failed Request Analysis")

    failed_df = df[
        df["Status"].between(400, 599)
    ]

    if not failed_df.empty:

        st.warning(
            f"{len(failed_df)} failed requests detected."
        )

        st.dataframe(
            failed_df,
            use_container_width=True
        )

    else:

        st.success("No failed requests found!")

    st.markdown("---")

    # ======================================
    # HTTP REQUEST METHOD ANALYSIS
    # ======================================

    st.header("🔍 HTTP Request Methods")

    method_counts = (
        df["Method"]
        .value_counts()
        .reset_index()
    )

    method_counts.columns = [
        "Method",
        "Requests"
    ]

    fig_methods = px.pie(
        method_counts,
        names="Method",
        values="Requests",
        title="Request Method Distribution",
        hole=0.4
    )

    st.plotly_chart(
        fig_methods,
        use_container_width=True
    )

    st.markdown("---")

    # ======================================
    # COMPLETE SERVER LOGS
    # ======================================

    st.header("📋 Complete Server Log Records")

    st.dataframe(
        df,
        use_container_width=True
    )

    # ======================================
    # DOWNLOAD ANALYSED LOGS
    # ======================================

    st.subheader("⬇️ Download Analysed Logs")

    csv_data = df.to_csv(index=False)

    st.download_button(
        label="Download CSV File",
        data=csv_data,
        file_name="analysed_logs.csv",
        mime="text/csv"
    )


# ==========================================
# FOOTER
# ==========================================

st.markdown("---")

st.caption(
    "Cloud-Based Server Log Monitoring and Error Detection System"
)

st.caption(
    "Developed as a Cloud Computing Academic Project"
)
