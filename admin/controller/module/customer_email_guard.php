<?php
namespace Opencart\Admin\Controller\Extension\CustomerEmailGuard\Module;

class CustomerEmailGuard extends \Opencart\System\Engine\Controller {
    private const EXTENSION = 'customer_email_guard';
    private const CODE = 'customer_email_guard';
    private const SETTING_CODE = 'module_customer_email_guard';
    private const MODIFICATION_CODE = 'customer_email_guard_email_validation';

    public function add(): void {
        $this->index();
    }

    public function index(): void {
        $this->load->language('extension/' . self::EXTENSION . '/module/' . self::CODE);

        $this->document->setTitle($this->language->get('heading_title'));

        $data['breadcrumbs'] = [];
        $data['breadcrumbs'][] = [
            'text' => $this->language->get('text_home'),
            'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
        ];
        $data['breadcrumbs'][] = [
            'text' => $this->language->get('text_extension'),
            'href' => $this->url->link('marketplace/extension', 'user_token=' . $this->session->data['user_token'] . '&type=module')
        ];
        $data['breadcrumbs'][] = [
            'text' => $this->language->get('heading_title'),
            'href' => $this->url->link('extension/' . self::EXTENSION . '/module/' . self::CODE, 'user_token=' . $this->session->data['user_token'])
        ];

        $data['save'] = $this->url->link('extension/' . self::EXTENSION . '/module/' . self::CODE . '.save', 'user_token=' . $this->session->data['user_token']);
        $data['back'] = $this->url->link('marketplace/extension', 'user_token=' . $this->session->data['user_token'] . '&type=module');

        foreach ($this->getLanguageKeys() as $key) {
            $data[$key] = $this->language->get($key);
        }

        $guard = $this->getGuard();

        $data['module_customer_email_guard_status'] = $this->config->has('module_customer_email_guard_status') ? (int)$this->config->get('module_customer_email_guard_status') : 1;
        $data['module_customer_email_guard_allowed_domains'] = $this->config->has('module_customer_email_guard_allowed_domains')
            ? (string)$this->config->get('module_customer_email_guard_allowed_domains')
            : $guard->getDefaultAllowedDomainsText();

        $data['header'] = $this->load->controller('common/header');
        $data['column_left'] = $this->load->controller('common/column_left');
        $data['footer'] = $this->load->controller('common/footer');

        $this->response->setOutput($this->load->view('extension/' . self::EXTENSION . '/module/' . self::CODE, $data));
    }

    public function save(): void {
        $this->load->language('extension/' . self::EXTENSION . '/module/' . self::CODE);

        $json = [];

        if (!$this->user->hasPermission('modify', 'extension/' . self::EXTENSION . '/module/' . self::CODE)) {
            $json['error'] = $this->language->get('error_permission');
        }

        $guard = $this->getGuard();
        $allowed_domains_result = $guard->sanitizeAllowedDomainsInput((string)($this->request->post['module_customer_email_guard_allowed_domains'] ?? ''));

        if (!$json && $allowed_domains_result['invalid']) {
            $json['error'] = sprintf($this->language->get('error_allowed_domains'), implode(', ', $allowed_domains_result['invalid']));
        }

        if (!$json) {
            $this->load->model('setting/setting');

            $data = [
                'module_customer_email_guard_status' => (int)($this->request->post['module_customer_email_guard_status'] ?? 0),
                'module_customer_email_guard_allowed_domains' => implode("\n", $allowed_domains_result['domains'])
            ];

            $this->model_setting_setting->editSetting(self::SETTING_CODE, $data);

            $json['success'] = $this->language->get('text_success');
        }

        $this->response->addHeader('Content-Type: application/json');
        $this->response->setOutput(json_encode($json));
    }

    public function install(): void {
        $this->load->model('setting/setting');

        $guard = $this->getGuard();

        $settings = [];

        if (!$this->config->has('module_customer_email_guard_status')) {
            $settings['module_customer_email_guard_status'] = 1;
        }

        if (!$this->config->has('module_customer_email_guard_allowed_domains')) {
            $settings['module_customer_email_guard_allowed_domains'] = $guard->getDefaultAllowedDomainsText();
        }

        if ($settings) {
            $settings = [
                'module_customer_email_guard_status' => $settings['module_customer_email_guard_status'] ?? (int)$this->config->get('module_customer_email_guard_status'),
                'module_customer_email_guard_allowed_domains' => $settings['module_customer_email_guard_allowed_domains'] ?? (string)$this->config->get('module_customer_email_guard_allowed_domains')
            ];

            $this->model_setting_setting->editSetting(self::SETTING_CODE, $settings);
        }

        $this->installModification();
        $this->refreshModifications();
    }

    public function uninstall(): void {
        $this->load->model('setting/setting');
        $this->model_setting_setting->deleteSetting(self::SETTING_CODE);

        $this->load->model('setting/modification');
        $modification_info = $this->model_setting_modification->getModificationByCode(self::MODIFICATION_CODE);

        if ($modification_info) {
            $this->model_setting_modification->deleteModification((int)$modification_info['modification_id']);
        }
    }

    /**
     * @return array<int, string>
     */
    private function getLanguageKeys(): array {
        return [
            'heading_title',
            'text_extension',
            'text_edit',
            'text_enabled',
            'text_disabled',
            'text_whitelist_note',
            'entry_status',
            'entry_allowed_domains',
            'help_allowed_domains',
            'button_save',
            'button_back'
        ];
    }

    private function getGuard(): \CustomerEmailGuard\EmailGuard {
        require_once(DIR_EXTENSION . self::EXTENSION . '/system/library/customer_email_guard.php');

        return new \CustomerEmailGuard\EmailGuard($this->config);
    }

    private function installModification(): void {
        $xml_file = DIR_EXTENSION . self::EXTENSION . '/install.ocmod.xml';

        if (!is_file($xml_file)) {
            return;
        }

        $xml = file_get_contents($xml_file);

        if (!$xml) {
            return;
        }

        $this->load->model('setting/modification');

        $modification_info = $this->model_setting_modification->getModificationByCode(self::MODIFICATION_CODE);

        if ($modification_info) {
            $this->model_setting_modification->deleteModification((int)$modification_info['modification_id']);
        }

        $this->model_setting_modification->addModification([
            'extension_install_id' => 0,
            'name' => 'Customer Email Guard: RU/RF whitelist validation',
            'description' => 'Adds strict .ru/.рф email domain validation to customer registration, checkout registration, account edit and API customer data.',
            'code' => self::MODIFICATION_CODE,
            'author' => 'AK / ChatGPT',
            'version' => '1.0.2',
            'link' => '',
            'xml' => $xml,
            'status' => 1
        ]);
    }


    private function refreshModifications(): void {
        // Apply OCMOD changes immediately after the module is installed/enabled.
        // If the current admin group has no permission to refresh modifications, the manual refresh step in admin still works.
        try {
            $this->load->controller('marketplace/modification.refresh');
        } catch (\Throwable $e) {
            $this->log->write('Customer Email Guard: modification refresh was skipped: ' . $e->getMessage());
        }
    }
}
