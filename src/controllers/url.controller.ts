import {
    JsonController,
    Post,
    Body
} from "routing-controllers";

import { UrlFeatureService } from "../services/urlFeature.service";
import { CheckUrlDto } from "../dto/url.checker.dto";
import { PhishingDetectorService } from "../services/phisingdetector.service";

@JsonController("/url")
export class UrlController {

    @Post("/check-url")
    async checkUrl(@Body({ validate: true }) body: CheckUrlDto) {

        const { url } = body;

        const features = UrlFeatureService.extract(url);

        const result = PhishingDetectorService.detect(features);

        return {
            url,
            result,
            features
        };

    }

}