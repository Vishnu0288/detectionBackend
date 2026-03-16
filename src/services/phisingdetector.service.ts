export class PhishingDetectorService {

  static detect(features: any) {

    let score = 0;

    // protocol
    if (!features.hasHttps) score += 1;

    // URL length
    if (features.urlLength > 75) score += 2;
    else if (features.urlLength > 50) score += 1;

    // dots / subdomains
    if (features.dots >= 5) score += 2;
    else if (features.dots >= 3) score += 1;

    // hyphens
    if (features.hyphenCount >= 3) score += 2;
    else if (features.hyphenCount >= 1) score += 1;

    // suspicious keywords
    if (features.hasSuspiciousKeyword) score += 2;

    // @ symbol
    if (features.hasAtSymbol) score += 3;

    // IP address
    if (features.hasIp) score += 3;

    // numeric domain
    if (features.hasNumericDomain) score += 1;

    // URL shorteners
    if (features.hasShortener) score += 2;

    // special characters
    if (features.hasSpecialChars) score += 1;

    // excessive subdomains
    if (features.subdomains >= 3) score += 2;

    // classification
    if (score >= 6) return "phishing";
    if (score >= 3) return "suspicious";

    return "safe";

  }

}