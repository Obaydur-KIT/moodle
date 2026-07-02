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
 * Direct SSO bridge for TMS (GSB) to start the shared Keycloak OAuth2 login flow.
 *
 * TMS/GSB and Moodle authenticate against the same Keycloak realm ("tms"), so a
 * user with an active Keycloak session in one app is not re-prompted for
 * credentials in the other. TMS can redirect users here to skip Moodle's
 * intermediate login page and go straight to Keycloak.
 *
 * Optional query param:
 * - wantsurl: local Moodle path to land on after login, e.g. /my/
 *
 * The issuer used here is created/updated by admin/cli/configure_keycloak_sso.php.
 *
 * @package    core
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require_once(__DIR__ . '/../config.php');

// Keep in sync with the issuer name created by admin/cli/configure_keycloak_sso.php.
const TMS_KEYCLOAK_ISSUER_NAME = 'SNSOP Keycloak';

$wantsurl = optional_param('wantsurl', '/', PARAM_LOCALURL);

$PAGE->set_context(context_system::instance());
$PAGE->set_url(new moodle_url('/login/tms_sso.php'));

if (!\auth_oauth2\api::is_enabled()) {
    throw new \moodle_exception('notenabled', 'auth_oauth2');
}

$issuer = null;
foreach (\core\oauth2\api::get_all_issuers(true) as $candidate) {
    if ($candidate->is_available_for_login() && $candidate->get('name') === TMS_KEYCLOAK_ISSUER_NAME) {
        $issuer = $candidate;
        break;
    }
}

if (!$issuer) {
    throw new \moodle_exception('issuernologin', 'auth_oauth2');
}

$params = [
    'id' => $issuer->get('id'),
    'sesskey' => sesskey(),
];

if (!empty($wantsurl)) {
    $params['wantsurl'] = $wantsurl;
}

redirect(new moodle_url('/auth/oauth2/login.php', $params));
