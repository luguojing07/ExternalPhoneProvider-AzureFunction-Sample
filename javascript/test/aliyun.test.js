'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash, createHmac } = require('node:crypto');
const { selectProvider } = require('../src/functions/providers');
const provider = selectProvider('aliyun');
const request = {
    channel: 'sms', endpoint: 'https://dysmsapi.aliyuncs.com/',
    credential: { identity: 'offlineId', secret: 'offlineSecret' },
    env: { ALIYUN_SIGN_NAME: '测试签名', ALIYUN_TEMPLATE_CODE: 'SMS_123456' },
    delivery: { phoneNumber: '+8613800000000', otp: '012345' },
};
test('build a signed form, preserve code and sign name, never put them in the URL', () => {
    const { method, url, headers, body } = provider.createRequest(request);
    assert.equal(url, request.endpoint);
    assert.equal(method, 'POST');
    const form = new URLSearchParams(body);
    assert.deepEqual(JSON.parse(form.get('TemplateParam')), { code: '012345' });
    assert.equal(form.get('PhoneNumbers'), request.delivery.phoneNumber);
    assert.equal(form.get('SignName'), request.env.ALIYUN_SIGN_NAME);
    const hash = s => createHash('sha256').update(s).digest('hex');
    const fields = ['content-type','host','x-acs-action','x-acs-content-sha256','x-acs-date','x-acs-signature-nonce','x-acs-version'];
    const head = fields.map(k => k + ':' + headers[k]).join('\n');
    const canonical = 'POST\n/\n\n' + head + '\n\n' + fields.join(';') + '\n' + hash(body);
    const signature = createHmac('sha256', request.credential.secret).update('ACS3-HMAC-SHA256\n' + hash(canonical)).digest('hex');
    assert.equal(headers.authorization, 'ACS3-HMAC-SHA256 Credential=offlineId,SignedHeaders=' + fields.join(';') + ',Signature=' + signature);
});
test('reject voice, missing OTP, numeric codes, unapproved destinations and changed origin', () => {
    for (const change of [{ channel: 'voice' }, { endpoint: 'https://example.com/' },
        { delivery: { ...request.delivery, otp: null } }, { delivery: { ...request.delivery, otp: 123456 } },
        { delivery: { ...request.delivery, phoneNumber: '+85200000000' } }]) {
        assert.throws(() => provider.createRequest({ ...request, ...change }));
    }
});
test('map provider acceptance, invalid results, rate limiting and policy blocks', () => {
    function status(Code, BizId, http = 200, validJson = true) {
        return provider.interpretResponse({ providerHttpStatus: http, ok: http >= 200 && http < 300, validJson, json: {Code, BizId} }).httpStatus;
    }
    assert.equal(status('OK', '123456'), 200);
    assert.equal(status('OK', '123456', 200, false), 502);
    assert.equal(status('OK', '123456', 400), 400);
    assert.equal(status('isv.BUSINESS_LIMIT_CONTROL'), 429);
    assert.equal(status('isv.BLACK_KEY_CONTROL_LIMIT'), 422);
    assert.equal(status('isv.SMS_TEMPLATE_ILLEGAL'), 502);
    assert.equal(status('unknown'), 502);
    assert.equal(status(undefined, undefined, 200, false), 502);
});

test('SendSms OK is acceptance even when the receipt cannot be stored', () => {
    for (const BizId of [undefined, null, '', 123, 'a'.repeat(129), 'bad\nreceipt', '<unsafe>']) {
        const result = provider.interpretResponse({
            ok: true, validJson: true, providerHttpStatus: 200, json: { Code: 'OK', BizId },
        });
        assert.equal(result.httpStatus, 200);
        assert.equal(result.outcome, 'Continue');
        assert.equal(result.failureReason, null);
        assert.equal(result.providerStatusName, 'OK');
        assert.equal(result.providerMessageId, null);
    }
});

test('preserve safe receipt IDs including caret, but never infer acceptance from a receipt alone', () => {
    for (const BizId of ['123456', '900000000000000000^0']) {
        const response = { ok: true, validJson: true, providerHttpStatus: 200, json: { Code: 'OK', BizId } };
        const result = provider.interpretResponse(response);
        assert.equal(result.httpStatus, 200);
        assert.equal(result.providerMessageId, BizId);
        for (const Code of [undefined, 'ok', 'UNKNOWN', 'isv.SMS_SIGNATURE_ILLEGAL']) {
            const failure = provider.interpretResponse({ ...response, json: { Code, BizId } });
            assert.equal(failure.httpStatus, 502);
            assert.equal(failure.providerMessageId, null);
        }
    }
});
