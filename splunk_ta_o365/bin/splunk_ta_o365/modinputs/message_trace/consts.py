#
# SPDX-FileCopyrightText: 2021 Splunk, Inc. <sales@splunk.com>
# SPDX-License-Identifier: LicenseRef-Splunk-8-2021
#
#
REALM_BASE_URIS = {
    "Worldwide": "https://reports.office365.com/ecp",
    "USGovGCC": "https://reports.office365.us/ecp",
    "USGovGCCHigh": "https://reports.office365.us/ecp",
    #"21Vianet":"https://ps.compliance.protection.partner.outlook.cn/ecp"  # not found
    "21Vianet":"https://partner.outlook.cn/ecp"
    
}
REPORTING_URL = "/reportingwebservice/reporting.svc/MessageTrace?$filter=StartDate eq datetime'{}Z' and EndDate eq datetime'{}Z'"
