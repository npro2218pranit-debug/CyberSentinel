"""Tiny translation table for the desktop app (English, Hindi, Hinglish)."""

STRINGS = {
    "en": {
        "nav.dashboard": "Dashboard", "nav.scan": "Scan", "nav.alerts": "Alerts",
        "nav.email": "Email", "nav.permissions": "Permissions", "nav.settings": "Settings",
        "nav.assistant": "Assistant", "nav.apps": "Apps", "nav.antivirus": "Antivirus", "nav.links": "Link guard",
        "login.title": "Welcome to CyberSentinel", "login.sub": "Enter your email to start.",
        "login.email": "Email", "login.continue": "Continue", "login.skip": "Continue without an email",
        "login.language": "Language",
        "dash.title": "Dashboard", "scan.title": "Scan a folder", "alerts.title": "Alerts",
        "email.title": "Email check (Gmail IMAP)", "perm.title": "Permissions",
        "settings.title": "Settings", "assist.title": "Assistant",
        "scan.browse": "Browse", "scan.scannow": "Scan now", "email.check": "Check email now",
        "settings.save": "Save settings", "settings.language": "Language",
        "assist.send": "Send", "assist.placeholder": "Ask something...",
        "assist.empty": "Ask me anything about CyberSentinel, the alerts or what to do next.",
        "assist.needkey": "Save an OpenRouter API key in Settings first.",
    },
    "hi": {
        "nav.dashboard": "डैशबोर्ड", "nav.scan": "स्कैन", "nav.alerts": "अलर्ट",
        "nav.email": "ईमेल", "nav.permissions": "अनुमतियाँ", "nav.settings": "सेटिंग्स",
        "nav.assistant": "सहायक", "nav.apps": "ऐप्स", "nav.antivirus": "एंटीवायरस", "nav.links": "लिंक गार्ड",
        "login.title": "CyberSentinel में स्वागत है", "login.sub": "शुरू करने के लिए अपना ईमेल डालें।",
        "login.email": "ईमेल", "login.continue": "आगे बढ़ें", "login.skip": "बिना ईमेल आगे बढ़ें",
        "login.language": "भाषा",
        "dash.title": "डैशबोर्ड", "scan.title": "फ़ोल्डर स्कैन करें", "alerts.title": "अलर्ट",
        "email.title": "ईमेल जाँच (Gmail IMAP)", "perm.title": "अनुमतियाँ",
        "settings.title": "सेटिंग्स", "assist.title": "सहायक",
        "scan.browse": "चुनें", "scan.scannow": "अब स्कैन करें", "email.check": "ईमेल जाँचें",
        "settings.save": "सेटिंग्स सेव करें", "settings.language": "भाषा",
        "assist.send": "भेजें", "assist.placeholder": "कुछ पूछें...",
        "assist.empty": "CyberSentinel, अलर्ट या आगे क्या करना है — कुछ भी पूछें।",
        "assist.needkey": "पहले सेटिंग्स में OpenRouter API key सेव करें।",
    },
    "hg": {
        "nav.dashboard": "Dashboard", "nav.scan": "Scan", "nav.alerts": "Alerts",
        "nav.email": "Email", "nav.permissions": "Permissions", "nav.settings": "Settings",
        "nav.assistant": "Assistant", "nav.apps": "Apps",
        "login.title": "CyberSentinel mein swagat hai", "login.sub": "Shuru karne ke liye email daalo.",
        "login.email": "Email", "login.continue": "Aage badho", "login.skip": "Bina email aage badho",
        "login.language": "Bhasha",
        "dash.title": "Dashboard", "scan.title": "Folder scan karo", "alerts.title": "Alerts",
        "email.title": "Email check (Gmail IMAP)", "perm.title": "Permissions",
        "settings.title": "Settings", "assist.title": "Assistant",
        "scan.browse": "Chuno", "scan.scannow": "Ab scan karo", "email.check": "Email check karo",
        "settings.save": "Settings save karo", "settings.language": "Bhasha",
        "assist.send": "Bhejo", "assist.placeholder": "Kuch pucho...",
        "assist.empty": "CyberSentinel, alerts ya aage kya karna hai - kuch bhi pucho.",
        "assist.needkey": "Pehle Settings mein OpenRouter API key save karo.",
    },
}

LANGUAGES = [("en", "English"), ("hi", "हिन्दी"), ("hg", "Hinglish")]


def t(lang: str, key: str) -> str:
    return STRINGS.get(lang, {}).get(key) or STRINGS["en"].get(key) or key
