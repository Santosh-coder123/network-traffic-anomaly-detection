from enum import Enum

class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Confidence(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"

def analyze_event_context(event_data):
    """
    Non-authoritative 'AI' Assistant logic.
    Provides context, reasoning, and recommendations based on event features.
    Does NOT determine the Status (Normal/Anomaly) - that is the model's job.
    """
    
    # Extract features safely
    try:
        packet_size = float(event_data.get("5", 0))
        src_port = int(event_data.get("3", 0))
        dest_port = int(event_data.get("4", 0))
        protocol = str(event_data.get("2", "UNKNOWN")).upper()
        # IP for context (not used in logic to avoid bias, but good for reporting)
        # src_ip = event_data.get("0", "unknown") 
    except:
        return {
            "risk_level": RiskLevel.LOW.value,
            "confidence": Confidence.LOW.value,
            "reasoning": "Insufficient data for detailed analysis.",
            "recommendation": "Monitor for further events."
        }

    # Default Assessment
    sys_analysis = {
        "risk_level": RiskLevel.LOW.value,
        "confidence": Confidence.MODERATE.value,
        "reasoning": "Traffic patterns appear consistent with standard operations.",
        "recommendation": "No immediate action required. Continue passive monitoring."
    }

    # Heuristic Rules (The "Knowledge Base")
    
    # 1. SSH Context
    if dest_port == 22:
        sys_analysis["risk_level"] = RiskLevel.HIGH.value
        sys_analysis["confidence"] = Confidence.HIGH.value
        sys_analysis["reasoning"] = "Inbound connection on Port 22 (SSH). This is a common administrative vector but frequently targeted by brute-force attacks."
        sys_analysis["recommendation"] = "Verify if this is an authorized administrative session. Check authentication logs for multiple failures."

    # 2. RDP/VNC Context
    elif dest_port in [3389, 5900]:
        sys_analysis["risk_level"] = RiskLevel.HIGH.value
        sys_analysis["confidence"] = Confidence.HIGH.value
        sys_analysis["reasoning"] = "Remote Desktop Protocol (RDP/VNC) usage detected. These protocols are high-value targets for ransomware lateral movement."
        sys_analysis["recommendation"] = "Confirm user identity immediately. Ensure this host is authorized for remote access."

    # 3. DNS Amplification Context
    elif dest_port == 53 and packet_size > 1000:
        sys_analysis["risk_level"] = RiskLevel.MEDIUM.value
        sys_analysis["confidence"] = Confidence.MODERATE.value
        sys_analysis["reasoning"] = f"Unusually large DNS packet ({packet_size} bytes). This size is atypical for standard queries and may indicate data exfiltration or amplification attempts."
        sys_analysis["recommendation"] = "Inspect DNS query content. Look for TXT records or encoded subdomains."

    # 4. Large Data Transfer (Web)
    elif dest_port in [80, 443] and packet_size > 50000:
        sys_analysis["risk_level"] = RiskLevel.MEDIUM.value
        sys_analysis["confidence"] = Confidence.LOW.value
        sys_analysis["reasoning"] = "Significant data payload on web ports. Could be a large file download, or potentially data exfiltration."
        sys_analysis["recommendation"] = "Correlate with endpoint DLP logs if available. specific URI verification recommended."

    # 5. Non-Standard High Ports
    elif dest_port > 1024 and packet_size < 100:
        sys_analysis["risk_level"] = RiskLevel.LOW.value
        sys_analysis["confidence"] = Confidence.LOW.value
        sys_analysis["reasoning"] = "Small packet on dynamic high port. Likely a keep-alive, ACK, or background service heartbeat."
        sys_analysis["recommendation"] = "Low priority. Ignore unless volume spikes."

    # 6. ICMP Context
    elif protocol == "ICMP":
        sys_analysis["risk_level"] = RiskLevel.LOW.value
        sys_analysis["confidence"] = Confidence.HIGH.value
        sys_analysis["reasoning"] = "ICMP (Ping/Control) traffic detected. Generally benign unless part of a flood."
        sys_analysis["recommendation"] = "Monitor for volume spikes (Ping Flood)."

    return sys_analysis
