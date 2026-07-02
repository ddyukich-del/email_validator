<?php
namespace CustomerEmailGuard;

final class EmailGuard {
    private const SETTING_STATUS = 'module_customer_email_guard_status';
    private const SETTING_ALLOWED_DOMAINS = 'module_customer_email_guard_allowed_domains';

    private const DEFAULT_ALLOWED_DOMAINS = [
        'yandex.ru',
        'ya.ru',
        'mail.ru',
        'bk.ru',
        'inbox.ru',
        'list.ru',
        'rambler.ru',
        'lenta.ru',
        'internet.ru',
        'pochta.ru',
        'qip.ru',
        'narod.ru'
    ];

    private const ERROR_MESSAGE = 'Некорректный email: регистрация доступна только с почтой в разрешенных российских доменах .ru и .рф.';

    private object $config;

    public function __construct(object $config) {
        $this->config = $config;
    }

    public function validate(string $email): string {
        if (!$this->isEnabled()) {
            return '';
        }

        $domain = $this->extractDomain($email);

        // Standard OpenCart validation is responsible for malformed email messages.
        if ($domain === '') {
            return '';
        }

        $domain = $this->normalizeDomain($domain);

        if ($domain === '' || !$this->isRussianDomain($domain)) {
            return self::ERROR_MESSAGE;
        }

        $allowed_domains = $this->getAllowedDomains();

        // Empty whitelist means: allow any valid .ru / .рф domain.
        if ($allowed_domains && !$this->isDomainAllowed($domain, $allowed_domains)) {
            return self::ERROR_MESSAGE;
        }

        return '';
    }

    public function getDefaultAllowedDomainsText(): string {
        return implode("\n", self::DEFAULT_ALLOWED_DOMAINS);
    }

    /**
     * @return array{domains: array<int, string>, invalid: array<int, string>}
     */
    public function sanitizeAllowedDomainsInput(string $raw): array {
        $domains = [];
        $invalid = [];

        foreach ($this->splitDomains($raw) as $item) {
            $original = $item;
            $wildcard = false;

            if (str_starts_with($item, '*.')) {
                $wildcard = true;
                $item = substr($item, 2);
            } elseif (str_starts_with($item, '.')) {
                $wildcard = true;
                $item = substr($item, 1);
            }

            $domain = $this->normalizeDomain($item);

            if ($domain === '' || !$this->isDomainSyntaxValid($domain) || !$this->isRussianDomain($domain)) {
                $invalid[] = $original;
                continue;
            }

            $domains[] = ($wildcard ? '*.' : '') . $domain;
        }

        $domains = array_values(array_unique($domains));
        sort($domains, SORT_NATURAL | SORT_FLAG_CASE);

        return [
            'domains' => $domains,
            'invalid' => array_values(array_unique($invalid))
        ];
    }

    private function isEnabled(): bool {
        if (method_exists($this->config, 'has') && $this->config->has(self::SETTING_STATUS)) {
            return (bool)$this->config->get(self::SETTING_STATUS);
        }

        // Fail closed by default: if module settings are not saved yet, protection is active.
        return true;
    }

    private function extractDomain(string $email): string {
        $email = trim($email);
        $pos = strrpos($email, '@');

        if ($pos === false) {
            return '';
        }

        return substr($email, $pos + 1);
    }

    private function getAllowedDomains(): array {
        if (method_exists($this->config, 'has') && !$this->config->has(self::SETTING_ALLOWED_DOMAINS)) {
            return self::DEFAULT_ALLOWED_DOMAINS;
        }

        $raw = (string)$this->config->get(self::SETTING_ALLOWED_DOMAINS);

        if (trim($raw) === '') {
            return [];
        }

        return $this->sanitizeAllowedDomainsInput($raw)['domains'];
    }

    /**
     * @return array<int, string>
     */
    private function splitDomains(string $raw): array {
        $raw = str_replace(["\r\n", "\r"], "\n", $raw);
        $items = preg_split('/[\s,;]+/u', $raw, -1, PREG_SPLIT_NO_EMPTY);

        if (!$items) {
            return [];
        }

        return array_map('trim', $items);
    }

    private function normalizeDomain(string $domain): string {
        $domain = trim($domain);

        if ($domain === '') {
            return '';
        }

        $domain = preg_replace('/^@+/u', '', $domain) ?? $domain;

        if (str_contains($domain, '://')) {
            $host = parse_url($domain, PHP_URL_HOST);
            $domain = is_string($host) ? $host : $domain;
        }

        $domain = preg_split('~/|\\\\|:\\d+~u', $domain, 2)[0] ?? $domain;
        $domain = trim($domain, " \t\n\r\0\x0B.");
        $domain = $this->toLower($domain);

        if ($domain === '' || str_contains($domain, '@')) {
            return '';
        }

        if (function_exists('idn_to_ascii')) {
            $flags = defined('IDNA_NONTRANSITIONAL_TO_ASCII') ? IDNA_NONTRANSITIONAL_TO_ASCII : 0;
            $variant = defined('INTL_IDNA_VARIANT_UTS46') ? INTL_IDNA_VARIANT_UTS46 : 0;
            $ascii = @idn_to_ascii($domain, $flags, $variant);

            if (is_string($ascii) && $ascii !== '') {
                $domain = $this->toLower($ascii);
            }
        }

        return $domain;
    }

    private function isRussianDomain(string $domain): bool {
        return str_ends_with($domain, '.ru')
            || str_ends_with($domain, '.xn--p1ai')
            || str_ends_with($domain, '.рф');
    }

    private function isDomainAllowed(string $domain, array $allowed_domains): bool {
        foreach ($allowed_domains as $allowed_domain) {
            $allowed_domain = $this->normalizeAllowedDomain((string)$allowed_domain);

            if ($allowed_domain === '') {
                continue;
            }

            if (str_starts_with($allowed_domain, '*.')) {
                $suffix = substr($allowed_domain, 2);

                if ($domain !== $suffix && str_ends_with($domain, '.' . $suffix)) {
                    return true;
                }

                continue;
            }

            if ($domain === $allowed_domain) {
                return true;
            }
        }

        return false;
    }

    private function normalizeAllowedDomain(string $domain): string {
        $wildcard = false;

        if (str_starts_with($domain, '*.')) {
            $wildcard = true;
            $domain = substr($domain, 2);
        }

        $domain = $this->normalizeDomain($domain);

        return $domain !== '' ? (($wildcard ? '*.' : '') . $domain) : '';
    }

    private function isDomainSyntaxValid(string $domain): bool {
        if (strlen($domain) > 253 || !str_contains($domain, '.')) {
            return false;
        }

        if (preg_match('/[\s\/:@]/u', $domain)) {
            return false;
        }

        return (bool)preg_match('/^[\p{L}0-9](?:[\p{L}0-9-]{0,61}[\p{L}0-9])?(?:\.[\p{L}0-9](?:[\p{L}0-9-]{0,61}[\p{L}0-9])?)+$/u', $domain);
    }

    private function toLower(string $value): string {
        return function_exists('mb_strtolower') ? mb_strtolower($value, 'UTF-8') : strtolower($value);
    }
}
