import {
    JsonController,
    Post,
    Body
} from "routing-controllers";

import { UrlFeatureService } from "../services/urlFeature.service";
import { CheckUrlDto } from "../dto/url.checker.dto";
import { PhishingDetectorService } from "../services/phisingdetector.service";
import { WebRiskServiceClient } from "@google-cloud/web-risk";

@JsonController("/url")
export class UrlController {

    private webRiskClient: WebRiskServiceClient;

    constructor() {
        this.webRiskClient = new WebRiskServiceClient({
            projectId: "olx-project-a5a6b",
            credentials: {
                client_email: "detect@olx-project-a5a6b.iam.gserviceaccount.com",
                private_key: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDKmbtl+IwMjwAE\n2v27Sv9gSmRFWZBUErUBUf4MM8Kk7DEoD80Ript6gFIUpqPNYHV46VzkZSWGfKsc\nKYU69U+8s8YDUF5+ZxPoo9QBvXemqTNWILINXLnmOHv+fvY5qfCPVMTlEen8JxgL\nxVdgTlWZQO6n8VFS0l2Y/sfIsXmR34tEWKDaoMoV/72vqnIG1GixNz0Bj3q1UHnU\nS7ZBXd0URNSjJLejIJXum5JsT3ot0cVhDb2QLc4xF0JMOwbxFXajLeAJDd2CWE+Z\nfbyA0+RNDkGbmeiShhv5rlLYSKyUKZopjYH02sGz61tdjweoBrJSxqQrrWnJEFM+\nHy4nSqndAgMBAAECggEAAjwt8BMM4HqXYnZUBEPwi0xmzMkPKY5HRutzpQjRJeah\nKDL8bSwdSP2vaiDof7SHtzzD1JU1E8W+UYI3wQ3BwnAtSA4T7MsQUim0hgxkDIej\nVFjp/fG+70ZCP+2Ao+Q3Di2+OlS3QxvfTQnxS9OxaA5qU5n67rH5bF2rMJCcqbpL\nkCpx6PtaXsW7e+mOnwHX7o1sFOF9CLIRM3qDt35qePmeKLxJjlQsT28qOkgsaMLk\nC449nth/MeeAJryBwIPsuY2dqK74UbBSttposhwN6HnQQf47G+RI2q0nd/Dk9t4j\nx+5nWQltonou2o2swN4YkRfRgodS8zPQdozbVjaIwQKBgQD5wfDaFHtMOqDIkU6L\nP2RBOtRjKWpw/d+w30hUDqSnt2V0G60PREu3mn72uMeaTpkDFOUWQE34v17iEd7n\n5oEj5D8DlLRqfeIzaBGgI3Qc6GAaTtKVGgnv0u27Qn+ddFG4TWnBXUZyxu75mRKX\n8j5OD4xGI5fknSu7uLDozXvjbQKBgQDPqg86wt3Xv7djAl9A3qSUYQQWSOT6x7FD\noTJoNuzqg29wsRc+ouktyBTwKxFd8pcDSkmFSiriZzSja1gNrvyxHbS3hi9QFZV7\nBi5OdeToIpDb8wX2Tdsn6o5C7R1dGzQRSBGYbNCeReyvZ4eohmOt2CjNzE2mRMMS\nnK/Q1W1qMQKBgGbsDBPigtjsBBwC/UoWynqzApkGlS2RASCDMuwoyKOwyOcrDIsR\nCt7TlOSZSvAE2btSXgFoaHlMa45f7OrFq4wd3/Xazupfi9rBVRoX4h6TiB7vQopd\nG6Ev2/XiNnKtX4vCowUjKgfcgNhswyPImPJUJ+szecGlH0ORnZ2iKB6VAoGAAZ9S\nfyMGmKjmxd8+30LeBkq7vXDUWSE2QVEBE89aCnr8Y+T+SX78U188yqOLfzBl/aCW\n8nOh4iLsRlqQVYsIblnND6H8vKNuh4eE1RgWsbmTaCR95260R5uNgPhZQmD0By6I\n9Kfk+VeSgcxNQwPJw5Hsv67Y7HOdEogm13rTYAECgYEAo4WMuDEm0hfR0sVtZ2ck\nCCc3Zjspu6cMiP50JdJ6bubiIkjCkplFFLcci/QDNFZzLFrvor9/1WQFgkO8snNs\nuBwdw8vizTex3+VDGVx/TbpGaV5N22upjDAylRyNM9+siGnk1xIFwmktVR3bZahG\n5tX5Q1Y6Wa2ekAPeUOdwMiE=\n-----END PRIVATE KEY-----\n"
            }
        });
    }

    @Post("/check-url")
    async checkUrl(@Body({ validate: true }) body: CheckUrlDto) {
        try {
            const { url } = body;

            const features = UrlFeatureService.extract(url);

            const result = PhishingDetectorService.detect(features);

            const webRisk = await this.checkWebRisk(url);

            return {
                url,
                result,
                features,
                webRisk
            };

        } catch (error: any) {
            console.error("Error in checkUrl:", error);

            return {
                error: error.message
            };
        }
    }

    private async checkWebRisk(urlToCheck: string) {
        try {

            const request: any = {
                uri: urlToCheck,
                threatTypes: [
                    "SOCIAL_ENGINEERING",
                    "MALWARE",
                    "UNWANTED_SOFTWARE"
                ]
            };

            const [response] = await this.webRiskClient.searchUris(request);

            if (response.threat) {
                return {
                    isThreat: true,
                    threatTypes: response.threat.threatTypes ?? [],
                    expireTime: response.threat.expireTime?.seconds ?? null
                };
            }

            return {
                isThreat: false,
                threatTypes: [],
                expireTime: null
            };

        } catch (error: any) {

            console.error("Web Risk API error:", error);

            return {
                isThreat: false,
                threatTypes: [],
                expireTime: null,
                error: error.message
            };
        }
    }
}