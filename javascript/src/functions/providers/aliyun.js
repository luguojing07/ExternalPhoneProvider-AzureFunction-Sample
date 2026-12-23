'use strict';

const { createHash, createHmac, randomUUID } = require('node:crypto');
const { OUTCOME, ProviderResult, classifyFailure } = require('../providerResult');

const endpointUrl = 'https://dysmsapi.aliyuncs.com/';
const credentialSpec = Object.freeze({
    mode: 'apiKey',
    identityKeyVaultSecretName: 'aliyun-access-key-id',
    keyVaultSecretName: 'aliyun-access-key-secret',
});
const algorithm = 'ACS3-HMAC-SHA256';
const knownFailures = new Set([
    'isv.SMS_SIGNATURE_ILLEGAL', 'isv.SMS_TEMPLATE_ILLEGAL', 'isv.TEMPLATE_PARAMS_ILLEGAL',
    'isv.TEMPLATE_MISSING_PARAMETERS', 'isv.AMOUNT_NOT_ENOUGH', 'isv.MOBILE_NUMBER_ILLEGAL',
    'SignatureDoesNotMatch', 'InvalidAccessKeyId.NotFound',
]);

function sha256(value) {
    return createHash('sha256').update(value, 'utf8').digest('hex');
}

function createRequest({ channel, endpoint, delivery, credential, env }) {
    if (channel !== 'sms' || endpoint !== endpointUrl) throw new Error('Unsupported channel or endpoint');
    if (!/^\+861[0-9]{10}$/.test(delivery.phoneNumber)) throw new Error('Unsupported destination');
    if (typeof delivery.otp !== 'string' || !/^[0-9]{4,6}$/.test(delivery.otp)) {
        throw new Error('Missing or unsupported template code');
    }
    if (!env.ALIYUN_SIGN_NAME || !env.ALIYUN_TEMPLATE_CODE || !credential.identity || !credential.secret) {
        throw new Error('Missing SMS configuration');
    }
    const body = new URLSearchParams({
        PhoneNumbers: delivery.phoneNumber,
        SignName: env.ALIYUN_SIGN_NAME,
        TemplateCode: env.ALIYUN_TEMPLATE_CODE,
        TemplateParam: JSON.stringify({ code: delivery.otp }),
    }).toString();
    const headers = {
        'content-type': 'application/x-www-form-urlencoded',
        host: 'dysmsapi.aliyuncs.com',
        'x-acs-action': 'SendSms',
        'x-acs-content-sha256': sha256(body),
        'x-acs-date': new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        'x-acs-signature-nonce': randomUUID(),
        'x-acs-version': '2017-05-25',
    };
    const names = Object.keys(headers).sort();
    const canonicalHeaders = names.map(name => name + ':' + headers[name] + '\n').join('');
    const signedHeaders = names.join(';');
    const canonical = ['POST', '/', '', canonicalHeaders, signedHeaders, headers['x-acs-content-sha256']].join('\n');
    const signature = createHmac('sha256', credential.secret)
        .update(algorithm + '\n' + sha256(canonical), 'utf8').digest('hex');
    headers.authorization = algorithm + ' Credential=' + credential.identity
        + ',SignedHeaders=' + signedHeaders + ',Signature=' + signature;
    return { url: endpointUrl, method: 'POST', headers, body };
}

function interpretResponse(response) {
    const code = response.json?.Code;
    const bizId = response.json?.BizId;
    // SendSms reports acceptance in Code. BizId is only a receipt lookup key.
    const accepted = response.ok && response.validJson && code === 'OK';
    const safeReceipt = typeof bizId === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:^-]{0,127}$/.test(bizId);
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
        providerMessageId: accepted && safeReceipt ? bizId : null,
        httpStatus: throttled ? 429 : undefined,
        failureReason: throttled ? 'provider_throttled' : classifyFailure({
            providerHttpStatus: response.providerHttpStatus, outcome, statusRecognized, validJson: response.validJson,
        }),
    });
}

module.exports = Object.freeze({ name: 'aliyun', authenticationMode: 'apiKey', credentialSpec, createRequest, interpretResponse });
