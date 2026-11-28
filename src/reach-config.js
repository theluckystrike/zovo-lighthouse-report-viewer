'use strict';
module.exports = {
  prefix: 'zovoLighthouseReport',
  triesKey: 'zovoLighthouseReport.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditLighthouseReport', title: 'Audit Lighthouse report', command: 'zovoLighthouseReport.auditLighthouseReport' },
    { id: 'diffLighthouseReport', title: 'Compare two Lighthouse reports', command: 'zovoLighthouseReport.diffLighthouseReport' },
    { id: 'exportLighthouseInventory', title: 'Export Lighthouse inventory', command: 'zovoLighthouseReport.exportLighthouseInventory' },
  ],
};
