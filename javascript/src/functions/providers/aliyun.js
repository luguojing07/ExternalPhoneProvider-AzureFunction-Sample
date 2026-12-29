'use strict';

const { createHash, createHmac, randomUUID } = require('node:crypto');
const { OUTCOME, ProviderResult, classifyFailure } = require('../providerResult');

const endpointUrl = 'https://dysmsapi.aliyuncs.com/';
// The SendMessageToGlobe API region is independent of the recipient's country.
const globeRegion = 'ap-southeast-1';
const globeUrl = 'https://dysmsapi.' + globeRegion + '.aliyuncs.com/';
const credentialSpec = Object.freeze({
    mode: 'apiKey',
    identityKeyVaultSecretName: 'aliyun-access-key-id',
    keyVaultSecretName: 'aliyun-access-key-secret',
});
const algorithm = 'ACS3-HMAC-SHA256';
const knownFailures = new Set([
    'isv.SMS_SIGNATURE_ILLEGAL', 'isv.SMS_TEMPLATE_ILLEGAL', 'isv.TEMPLATE_PARAMS_ILLEGAL',
    'isv.TEMPLATE_MISSING_PARAMETERS', 'isv.AMOUNT_NOT_ENOUGH', 'isv.MOBILE_NUMBER_ILLEGAL',
    'SignatureDoesNotMatch', 'InvalidAccessKeyId.NotFound', 'InvalidRegion',
]);

function sha256(value) {
    return createHash('sha256').update(value, 'utf8').digest('hex');
}

function createRequest({ channel, endpoint, delivery, credential, env }) {
    if (channel !== 'sms' || endpoint !== endpointUrl) throw new Error('Unsupported channel or endpoint');
    const { phoneNumber } = delivery;
    if (typeof phoneNumber !== 'string') throw new Error('Unsupported destination');
    const mainland = /^\+861[0-9]{10}$/.test(phoneNumber);
    const hongKong = /^\+852[4-9][0-9]{7}$/.test(phoneNumber);
    if (!mainland && !hongKong && !/^\+(?:8536[0-9]{7}|52[2-9][0-9]{9})$/.test(phoneNumber)) {
        throw new Error('Unsupported destination');
    }
    if (typeof delivery.otp !== 'string' || !/^[0-9]{4,6}$/.test(delivery.otp)) {
        throw new Error('Missing or unsupported template code');
    }
    if (!credential.identity || !credential.secret || (mainland && (!env.ALIYUN_SIGN_NAME || !env.ALIYUN_TEMPLATE_CODE))) {
        throw new Error('Missing SMS configuration');
    }
    const url = mainland ? endpointUrl : globeUrl;
    const body = new URLSearchParams(mainland ? {
        PhoneNumbers: phoneNumber,
        SignName: env.ALIYUN_SIGN_NAME,
        TemplateCode: env.ALIYUN_TEMPLATE_CODE,
        TemplateParam: JSON.stringify({ code: delivery.otp }),
    } : {
        RegionId: globeRegion,
        To: phoneNumber.slice(1),
        // The registered Sender ID applies only to Hong Kong. Sign it with the rest of the form.
        ...(hongKong ? { From: 'COMTECH' } : {}),
        Type: 'OTP',
        Message: 'Your COMTECH verification code is ' + delivery.otp + '. Do not share this code with anyone.',
    }).toString();
    const headers = {
        'content-type': 'application/x-www-form-urlencoded',
        host: new URL(url).host,
        'x-acs-action': mainland ? 'SendSms' : 'SendMessageToGlobe',
        'x-acs-content-sha256': sha256(body),
        'x-acs-date': new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        'x-acs-signature-nonce': randomUUID(),
        'x-acs-version': mainland ? '2017-05-25' : '2018-05-01',
    };
    const names = Object.keys(headers).sort();
    const canonicalHeaders = names.map(name => name + ':' + headers[name] + '\n').join('');
    const signedHeaders = names.join(';');
    const canonical = ['POST', '/', '', canonicalHeaders, signedHeaders, headers['x-acs-content-sha256']].join('\n');
    const signature = createHmac('sha256', credential.secret)
        .update(algorithm + '\n' + sha256(canonical), 'utf8').digest('hex');
    headers.authorization = algorithm + ' Credential=' + credential.identity
        + ',SignedHeaders=' + signedHeaders + ',Signature=' + signature;
    return { url, method: 'POST', headers, body };
}

function interpretResponse(response) {
    const json = response.json ?? {};
    const globe = Object.hasOwn(json, 'ResponseCode') || Object.hasOwn(json, 'MessageId');
    const code = globe ? json.ResponseCode : json.Code;
    const receipt = globe ? json.MessageId : json.BizId;
    // Never infer acceptance from a receipt or a conflicting status.
    const accepted = response.ok && response.validJson && code === 'OK'
        && (!globe || !Object.hasOwn(json, 'Code') || json.Code === 'OK');
    const safeReceipt = typeof receipt === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:^-]{0,127}$/.test(receipt);
    const blocked = code === 'isv.BLACK_KEY_CONTROL_LIMIT';
    const throttled = code === 'isv.BUSINESS_LIMIT_CONTROL' || response.providerHttpStatus === 429;
    let outcome = OUTCOME.FAIL;
    if (accepted) outcome = OUTCOME.CONTINUE;
    else if (blocked) outcome = OUTCOME.BLOCK;
    const statusRecognized = accepted || blocked || throttled || knownFailures.has(code);
    return new ProviderResult({
        outcome, statusRecognized, providerHttpStatus: response.providerHttpStatus,
        providerStatusName: statusRecognized && (knownFailures.has(code) || blocked || accepted
            || code === 'isv.BUSINESS_LIMIT_CONTROL') ? code : null,
        providerMessageId: accepted && safeReceipt ? receipt : null,
        httpStatus: throttled ? 429 : undefined,
        failureReason: throttled ? 'provider_throttled' : classifyFailure({
            providerHttpStatus: response.providerHttpStatus, outcome, statusRecognized, validJson: response.validJson,
        }),
    });
}

module.exports = Object.freeze({ name: 'aliyun', authenticationMode: 'apiKey', credentialSpec, createRequest, interpretResponse });
