<?php

// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Idempotently create/update the OAuth2 issuer used for SNSOP Keycloak SSO
 * (see public/login/snsop_sso.php) and enable the auth_oauth2 plugin.
 *
 * Re-running this script updates the existing issuer instead of duplicating it,
 * so it is safe to run again after a fresh database import or a client secret
 * rotation.
 *
 * Required:
 *   --baseurl=https://keycloak.karoothitbd.com/realms/tms
 *   --clientid=moodle
 *   --clientsecret=...        (or set the KEYCLOAK_MOODLE_CLIENT_SECRET env var instead)
 *
 * Example:
 *   php admin/cli/configure_keycloak_sso.php \
 *     --baseurl=https://keycloak.karoothitbd.com/realms/tms \
 *     --clientid=moodle \
 *     --clientsecret=$KEYCLOAK_MOODLE_CLIENT_SECRET
 *
 * @package    core
 * @subpackage cli
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define('CLI_SCRIPT', true);

require(__DIR__ . '/../../config.php');
require_once($CFG->libdir . '/clilib.php');

/** Name used to identify this issuer on repeat runs; keep in sync with public/login/snsop_sso.php. */
const SNSOP_KEYCLOAK_ISSUER_NAME = 'SNSOP Keycloak';

list($options, $unrecognized) = cli_get_params(
    [
        'help' => false,
        'baseurl' => '',
        'clientid' => '',
        'clientsecret' => '',
    ],
    [
        'h' => 'help',
    ]
);

if ($unrecognized) {
    $unrecognized = implode("\n  ", $unrecognized);
    cli_error(get_string('cliunknowoption', 'admin', $unrecognized));
}

if ($options['help']) {
    echo "Create/update the OAuth2 issuer used for SNSOP Keycloak SSO.

Options:
--baseurl=<url>         Keycloak realm base URL, e.g. https://keycloak.karoothitbd.com/realms/tms
--clientid=<id>         Keycloak client id registered for Moodle
--clientsecret=<secret> Keycloak client secret (or set env KEYCLOAK_MOODLE_CLIENT_SECRET)
-h, --help              Print this help.
";
    exit(0);
}

$baseurl = trim((string) $options['baseurl']);
$clientid = trim((string) $options['clientid']);
$clientsecret = trim((string) $options['clientsecret']) ?: (string) getenv('KEYCLOAK_MOODLE_CLIENT_SECRET');

if ($baseurl === '' || $clientid === '' || $clientsecret === '') {
    cli_error('--baseurl, --clientid and a client secret (--clientsecret or KEYCLOAK_MOODLE_CLIENT_SECRET) are all required. Use --help for usage.');
}

// Run with admin privileges so the oauth2 API's require_capability() checks pass.
$admin = get_admin();
if (!$admin) {
    cli_error('No admin account was found.');
}
\core\cron::setup_user($admin);

$existing = null;
foreach (\core\oauth2\api::get_all_issuers() as $candidate) {
    if ($candidate->get('name') === SNSOP_KEYCLOAK_ISSUER_NAME) {
        $existing = $candidate;
        break;
    }
}

$data = (object) [
    'name' => SNSOP_KEYCLOAK_ISSUER_NAME,
    // The persistent field definition allows a null image, but this Moodle
    // instance's DB schema has 'image' as NOT NULL — pass '' explicitly.
    'image' => '',
    'servicetype' => 'custom',
    'baseurl' => $baseurl,
    'clientid' => $clientid,
    'clientsecret' => $clientsecret,
    'loginscopes' => 'openid profile email',
    'loginscopesoffline' => 'openid profile email',
    'showonloginpage' => \core\oauth2\issuer::EVERYWHERE,
    'requireconfirmation' => 0,
    'enabled' => 1,
];

if ($existing) {
    $data->id = $existing->get('id');
    $issuer = \core\oauth2\api::update_issuer($data);
    cli_writeln("Updated existing issuer '" . SNSOP_KEYCLOAK_ISSUER_NAME . "' (id={$issuer->get('id')}).");
} else {
    $issuer = \core\oauth2\api::create_issuer($data);
    cli_writeln("Created issuer '" . SNSOP_KEYCLOAK_ISSUER_NAME . "' (id={$issuer->get('id')}).");
}

// (Re)run OIDC discovery so the authorization/token/userinfo/jwks endpoints stay in sync
// with Keycloak. create_issuer() already does this on first creation; do it explicitly
// here too so update runs also pick up endpoint changes.
$serviceclass = \core\oauth2\service\custom::class;
$discovered = $serviceclass::discover_endpoints($issuer);
cli_writeln("Discovered {$discovered} endpoint(s) from {$baseurl}/.well-known/openid-configuration.");

// Field mappings: Keycloak standard OIDC claims -> Moodle profile fields.
$fieldmappings = [
    'email' => 'email',
    'given_name' => 'firstname',
    'family_name' => 'lastname',
];

$existingmappings = [];
foreach (\core\oauth2\api::get_user_field_mappings($issuer) as $mapping) {
    $existingmappings[$mapping->get('externalfield')] = $mapping;
}

foreach ($fieldmappings as $externalfield => $internalfield) {
    $mappingdata = (object) [
        'issuerid' => $issuer->get('id'),
        'externalfield' => $externalfield,
        'internalfield' => $internalfield,
    ];

    if (isset($existingmappings[$externalfield])) {
        $mappingdata->id = $existingmappings[$externalfield]->get('id');
        \core\oauth2\api::update_user_field_mapping($mappingdata);
    } else {
        \core\oauth2\api::create_user_field_mapping($mappingdata);
    }
}
cli_writeln('Field mappings set: ' . implode(', ', array_map(
    fn($ext, $int) => "{$ext}->{$int}",
    array_keys($fieldmappings),
    $fieldmappings
)));

// Make sure the auth_oauth2 plugin itself is enabled (DB-stored, not in config.php).
\core\plugininfo\auth::enable_plugin('oauth2', 1);
cli_writeln('auth_oauth2 plugin enabled.');

cli_writeln('Done. Verify at Site administration > Server > OAuth 2 services, or visit /login/tms_sso.php.');
