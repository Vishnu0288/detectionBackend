export class UrlFeatureService {

  static extract(url: string) {

    const suspiciousKeywords = [
      "login",
      "verify",
      "secure",
      "update",
      "bank",
      "account",
      "signin",
      "confirm",
      "password",
      "wallet"
    ];

    const shorteners = [
      "bit.ly",
      "tinyurl.com",
      "goo.gl",
      "t.co",
      "ow.ly",
      "buff.ly",
      "is.gd"
    ];

    let hostname = "";
    let subdomains = 0;

    try {
      const parsed = new URL(url);
      hostname = parsed.hostname;
      subdomains = hostname.split(".").length - 2;
    } catch {}

    const hyphenCount = (url.match(/-/g) || []).length;

    return {
      urlLength: url.length,
      dots: (url.match(/\./g) || []).length,
      hasHttps: url.startsWith("https"),
      hasAtSymbol: url.includes("@"),
      hasIp: /(\d{1,3}\.){3}\d{1,3}/.test(url),
      hyphenCount,
      subdomains,
      hasSuspiciousKeyword: suspiciousKeywords.some(word =>
        url.toLowerCase().includes(word)
      ),
      hasNumericDomain: /\d/.test(hostname),
      hasShortener: shorteners.some(short => url.includes(short)),
      hasSpecialChars: /[!$%^*()+={}[\]|\\]/.test(url)
    };

  }

}