'use strict';
'require view';

return view.extend({
	render: function() {
		return E('div', { style: 'padding:0;margin:0' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px' }, [
				E('h2', { style: 'margin:0' }, '小米 R3G 无线诊断控制台 · V5.1'),
				E('a', {
					href: '/diag/',
					target: '_blank',
					class: 'btn cbi-button cbi-button-action'
				}, '全屏独立打开 /diag/ ↗')
			]),
			E('iframe', {
				src: '/diag/',
				style: 'width:100%;height:82vh;border:1px solid #334155;border-radius:8px;background:#0b1120'
			})
		]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
