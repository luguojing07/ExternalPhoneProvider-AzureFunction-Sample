'use strict';

const aliyun = require('./aliyun');
const infobip = require('./infobip');
const soprano = require('./soprano');
const telesign = require('./telesign');

function selectProvider(name) {
    switch (String(name || '').trim().toLowerCase()) {
        case 'aliyun': return aliyun;
        case 'infobip': return infobip;
        case 'soprano': return soprano;
        case 'telesign': return telesign;
        default: return null;
    }
}

module.exports = { selectProvider, infobip, soprano, telesign };
