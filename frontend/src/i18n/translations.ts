export type SupportedLanguage = "en" | "hi" | "mr";

export function normalizeLanguage(lang?: string | null): SupportedLanguage {
  if (lang === "hi" || lang === "mr") return lang;
  return "en";
}

export const translations: Record<
  SupportedLanguage,
  {
    nav: {
      dashboard: string;
      scanner: string;
      history: string;
      anomaly: string;
      threatpulse: string;
      profile: string;
      logout: string;
      welcome: string;
      statusBadge: string;
    };
    dashboard: {
      title: string;
      subtitle: string;
      newScan: string;
      totalScans: string;
      likelyScams: string;
      suspicious: string;
      noStrongWarnings: string;
      recentActivity: string;
      viewAllHistory: string;
      noScansTitle: string;
      noScansDesc: string;
    };
    scanner: {
      title: string;
      subtitle: string;
      tabMessage: string;
      tabUrl: string;
      tabQr: string;
      checkMessage: string;
      checkLink: string;
      scanQr: string;
    };
    result: {
      heuristicScore: string;
      recommendedSteps: string;
      mlEnglishNote: string | null;
    };
  }
> = {
  en: {
    nav: {
      dashboard: "Dashboard",
      scanner: "Scanner",
      history: "Scan History",
      anomaly: "Anomaly Detection",
      threatpulse: "ThreatPulse",
      profile: "Profile",
      logout: "Logout",
      welcome: "Welcome",
      statusBadge: "AI Threat Protection Active",
    },
    dashboard: {
      title: "Security Overview",
      subtitle: "Your personal threat detection summary and quick scanner access.",
      newScan: "New Scan",
      totalScans: "Total Scans",
      likelyScams: "Likely Scams",
      suspicious: "Suspicious",
      noStrongWarnings: "No Strong Warnings",
      recentActivity: "Recent Scan Activity",
      viewAllHistory: "View all history →",
      noScansTitle: "No scans recorded yet",
      noScansDesc: "Run your first message, link, or QR scan to see your threat history here.",
    },
    scanner: {
      title: "Threat Scanner",
      subtitle: "Check suspicious messages, emails, links, or QR codes with explainable detection results.",
      tabMessage: "Message / Email",
      tabUrl: "Link",
      tabQr: "QR Code",
      checkMessage: "Check Message",
      checkLink: "Check Link",
      scanQr: "Scan QR Code",
    },
    result: {
      heuristicScore: "Heuristic Risk Score",
      recommendedSteps: "Recommended Next Steps",
      mlEnglishNote: null,
    },
  },
  hi: {
    nav: {
      dashboard: "डैशबोर्ड",
      scanner: "स्कैनर",
      history: "स्कैन इतिहास",
      anomaly: "व्यवहार विसंगति",
      threatpulse: "थ्रेटपल्स",
      profile: "प्रोफ़ाइल",
      logout: "लॉगआउट",
      welcome: "स्वागत है",
      statusBadge: "AI सुरक्षा सक्रिय",
    },
    dashboard: {
      title: "सुरक्षा सारांश",
      subtitle: "आपका व्यक्तिगत खतरा विश्लेषण और त्वरित स्कैनर एक्सेस।",
      newScan: "नया स्कैन",
      totalScans: "कुल स्कैन",
      likelyScams: "संभावित धोखाधड़ी",
      suspicious: "संदिग्ध",
      noStrongWarnings: "कोई बड़ा संकेत नहीं",
      recentActivity: "हालिया स्कैन गतिविधि",
      viewAllHistory: "पूरा इतिहास देखें →",
      noScansTitle: "अभी तक कोई स्कैन नहीं है",
      noScansDesc: "अपना खतरा इतिहास देखने के लिए पहला संदेश, लिंक या QR स्कैन करें।",
    },
    scanner: {
      title: "थ्रेट स्कैनर",
      subtitle: "संदिग्ध संदेश, ईमेल, लिंक या QR कोड की स्पष्ट व्याख्या के साथ जाँच करें।",
      tabMessage: "संदेश / ईमेल",
      tabUrl: "लिंक",
      tabQr: "QR कोड",
      checkMessage: "संदेश जाँचें",
      checkLink: "लिंक जाँचें",
      scanQr: "QR कोड स्कैन करें",
    },
    result: {
      heuristicScore: "अनुमानित जोखिम स्कोर",
      recommendedSteps: "आगे के सुरक्षा कदम",
      mlEnglishNote:
        "पारदर्शिता सूचना: मशीन लर्निंग मॉडल अभी केवल अंग्रेज़ी संदेशों पर सत्यापित है; नियम-आधारित और URL जाँच हिंदी/हिंग्लिश संकेतों पर भी काम करती है।",
    },
  },
  mr: {
    nav: {
      dashboard: "डॅशबोर्ड",
      scanner: "स्कॅनर",
      history: "स्कॅन इतिहास",
      anomaly: "वर्तनातील विसंगती",
      threatpulse: "थ्रेटपल्स",
      profile: "प्रोफाइल",
      logout: "लॉगआउट",
      welcome: "स्वागत आहे",
      statusBadge: "AI सुरक्षा सक्रिय",
    },
    dashboard: {
      title: "सुरक्षा आढावा",
      subtitle: "तुमचा वैयक्तिक धोका तपासणी सारांश आणि जलद स्कॅनर.",
      newScan: "नवीन स्कॅन",
      totalScans: "एकूण स्कॅन",
      likelyScams: "संभाव्य फसवणूक",
      suspicious: "संशयास्पद",
      noStrongWarnings: "गंभीर इशारा नाही",
      recentActivity: "अलीकडील स्कॅन",
      viewAllHistory: "सर्व इतिहास पहा →",
      noScansTitle: "अद्याप कोणतेही स्कॅन नाहीत",
      noScansDesc: "तुमचा धोका इतिहास पाहण्यासाठी पहिला संदेश, लिंक किंवा QR स्कॅन करा.",
    },
    scanner: {
      title: "थ्रेट स्कॅनर",
      subtitle: "संशयास्पद संदेश, ईमेल, लिंक किंवा QR कोड स्पष्ट कारणासह तपासा.",
      tabMessage: "संदेश / ईमेल",
      tabUrl: "लिंक",
      tabQr: "QR कोड",
      checkMessage: "संदेश तपासा",
      checkLink: "लिंक तपासा",
      scanQr: "QR कोड स्कॅन करा",
    },
    result: {
      heuristicScore: "अंदाजे धोका गुण",
      recommendedSteps: "पुढील सुरक्षित पायऱ्या",
      mlEnglishNote:
        "पारदर्शकता टीप: मशीन लर्निंग मॉडेल सध्या फक्त इंग्रजी मजकुरावर तपासलेले आहे; नियम-आधारित व URL तपासणी मराठी/हिंग्लिश संकेतांवरही कार्य करते.",
    },
  },
};
