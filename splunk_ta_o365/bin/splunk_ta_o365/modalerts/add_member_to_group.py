#
# SPDX-FileCopyrightText: 2021 Splunk, Inc. <sales@splunk.com>
# SPDX-License-Identifier: LicenseRef-Splunk-8-2021
#
#
from __future__ import absolute_import

import sys
import json
import traceback

from urllib.parse import urlsplit
from splunklib.client import Service
from splunksdc.config import ConfigManager
from splunktaucclib.alert_actions_base import ModularAlertBase
from splunklib.binding import HTTPError

from splunk_ta_o365.common.portal import O365PortalRegistry
from splunk_ta_o365.common.tenant import O365Tenant
from splunk_ta_o365.common.settings import Proxy, Logging, APP_NAME

API_PATH = "/v1.0/groups/{group_id}/members/$ref"
ADD_MEMBER_PAYLOAD_PATH = "/v1.0/directoryObjects/{member_id}"


class AddMemberToGroupError(Exception):
    """
    Add member to group error.
    """

    pass


class O365AddMemberToGroupModularAlert(ModularAlertBase):
    """Class for O365 Add Member To Group modular alert."""

    def __init__(self, ta_name, alert_name):
        super(O365AddMemberToGroupModularAlert, self).__init__(ta_name, alert_name)

    def _required_args(self):
        return {
            "tenant_name": self.get_param("tenant_name"),
            "group_id": self.get_param("group_id"),
            "member_id": self.get_param("member_id"),
        }

    def _validate_params(self):
        required_args = self._required_args()
        errs = [key for key, val in required_args.items() if not val]
        if errs:
            raise ValueError(f"Required arguments are missing: {str(errs)}")

    def _create_config_manager(self):
        uri = urlsplit(self.splunk_uri, allow_fragments=False)
        service = Service(
            scheme=uri.scheme,
            host=uri.hostname,
            port=uri.port,
            app=APP_NAME,
            token=self.session_key,
        )

        config = ConfigManager(service)
        return config

    def _create_tenant(self, config):
        tenant_name = self.get_param("tenant_name")
        try:
            tenant = O365Tenant.create(config, tenant_name)
            return tenant
        except HTTPError as ex:
            msg = f"Could not find object id={tenant_name}"
            if msg in ex.body.decode("utf-8"):
                raise ValueError(f"Tenant name not found. tenant_name={tenant_name}")
            raise AddMemberToGroupError(ex)

    def _create_portal(self, registry, tenant):
        try:
            portal = tenant.create_graph_portal(registry)
            return portal
        except ValueError as ex:
            raise AddMemberToGroupError(
                "This API is available only under 'Worldwide' cloud deployment. Please check the provided tenant has endpoint=Worldwide and try again."
            )

    def _prepare(self):
        config = self._create_config_manager()
        tenant = self._create_tenant(config)
        registry = O365PortalRegistry.load(config)
        policy = tenant.create_v2_token_policy(registry)

        self.portal = self._create_portal(registry, tenant)
        token = self.portal.create_graph_token_provider(policy)

        proxy = Proxy.load(config._service.token)
        session = proxy.create_requests_session()
        self.session = token.auth(session)
        self.log_info(
            f"Required configurations have been prepared to add the member to the group."
        )

    def _parse_error_response(self, response, group_id, member_id):
        try:
            err_resp = json.loads(response.text)
            err_message = (
                err_resp["error"]["message"]
                if isinstance(err_resp.get("error"), dict)
                and err_resp["error"].get("message")
                else None
            )
            if err_message:
                if "object references already exist" in err_message.lower():
                    return (
                        f"Member id {member_id} already exists in group id {group_id}."
                    )
                elif response.status_code == 404:
                    return (
                        f"Group id {group_id} or Member id {member_id} was not found."
                    )
                else:
                    return err_message
            else:
                return response.text
        except Exception as exc:
            return response.text

    def _add_member_to_group(self):
        group_id = self.get_param("group_id")
        member_id = self.get_param("member_id")

        url = self.portal.make_url(API_PATH).format(group_id=group_id)

        payload = {
            "@odata.id": self.portal.make_url(ADD_MEMBER_PAYLOAD_PATH).format(
                member_id=member_id
            )
        }

        self.log_info(
            f"Sending request to add group member. url={url}, group_id={group_id}, member_id={member_id}"
        )

        self.session.headers.update(
            {
                "Content-type": "application/json",
                "Accept": "application/json",
                "user-agent": APP_NAME,
            }
        )
        try:
            response = self.session.post(url, json=payload, timeout=120)
            response.raise_for_status()
        except Exception as e:
            err_message = self._parse_error_response(response, group_id, member_id)
            raise AddMemberToGroupError(err_message)
        self.log_info(f"Successfully added member to the group.")

    def get_log_level(self):
        """Overriding the get_log_level since TA has custom logging configuration"""
        config = self._create_config_manager()
        load_logging = Logging.load(config)
        log_lvl = load_logging.get_log_level()
        return log_lvl

    def process_event(self, *args, **kwargs):
        self.log_info("Alert started.")
        status = 0
        try:
            self._validate_params()
            self._prepare()
            self._add_member_to_group()
            self.log_info("Alert finished.")
        except ValueError as ve:
            status = 3
            self.log_error(str(ve))
            self.log_error("Alert failed.")
        except Exception as e:
            self.log_error(f"Unexpected error: {str(e)}.")
            self.log_error(traceback.format_exc())
            self.log_error("Alert failed.")
            status = 5
        return status


def main():
    exitcode = O365AddMemberToGroupModularAlert(
        "splunk_ta_o365", "splunk_ta_o365_add_member_to_group"
    ).run(sys.argv)
    sys.exit(exitcode)
