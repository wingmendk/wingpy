# SPDX-License-Identifier: GPL-3.0-or-later
#
# Copyright (C) 2026 Wingmen Solutions ApS
# This file is part of wingpy, distributed under the terms of the GNU GPLv3.
# See the LICENSE, NOTICE, and AUTHORS files for more information.

import os
from ssl import SSLContext

from wingpy.base import RestApiBaseClass
from wingpy.response import ResponseMapping, ResponseSequence


class CiscoCyberVision(RestApiBaseClass):
    """
    Interact with the Cisco Cyber Vision API.

    Parameters
    ----------

    base_url : str | None, default=None
        Base URL of the API including `https://`.

        Must end with `/api/3.0`.

        Overrides the environment variable `WINGPY_CYBERVISION_BASE_URL`.

    token : str | None, default=None
        Token for API authentication sent in the `x-token-id` header.

        Overrides the environment variable `WINGPY_CYBERVISION_TOKEN`.

    verify : bool | SSLContext, default=True
        Boolean values will enable or disable the default SSL verification.

        Use an ssl.SSLContext to specify custom Certificate Authority.

    timeout : int, default=10
        Number of seconds to wait for HTTP responses before raising httpx.TimeoutException exception.

    retries : int, default=3
        Number of failed HTTP attempts allowed before raising httpx.HTTPStatusError exception.

    Examples
    --------
    ```python
    from wingpy import CiscoCyberVision

    cybervision = CiscoCyberVision(
        base_url="https://cybervision.example.com/api/3.0",
        token="ics-token",
    )

    rsp = cybervision.get("/sensors")
    print(rsp.status_code)
    ```
    """

    RETRY_RESPONSES = []
    """
    No explicit retry responses are defined for Cisco Cyber Vision.
    """

    MAX_CONNECTIONS = 10
    """
    The maximum number of concurrent connections opened to the Cisco Cyber Vision API.

    1 connection will be used for general synchronous requests.

    9 connections will be used for parallel asynchronous requests.
    """

    def __init__(
        self,
        *,
        base_url: str | None = None,
        token: str | None = None,
        verify: SSLContext | bool = True,
        timeout: int = 10,
        retries: int = 3,
    ):
        self.cybervision_url = base_url or os.getenv("WINGPY_CYBERVISION_BASE_URL")
        """
        The base URL for the Cisco Cyber Vision API.

        If not provided, it will be read from the environment variable `WINGPY_CYBERVISION_BASE_URL`.
        """

        self.token = token or os.getenv("WINGPY_CYBERVISION_TOKEN")
        """
        The authentication token for the Cisco Cyber Vision API.

        If not provided, it will be read from the environment variable `WINGPY_CYBERVISION_TOKEN`.
        """

        if not self.cybervision_url:
            raise ValueError(
                "Cisco Cyber Vision base_url must be provided either as argument or environment variable"
            )

        if not self.cybervision_url.endswith("/api/3.0"):
            raise ValueError("Cisco Cyber Vision base_url must end with /api/3.0")

        if not self.token:
            raise ValueError(
                "Cisco Cyber Vision token must be provided either as argument or environment variable"
            )

        super().__init__(
            base_url=self.cybervision_url,
            auth_lifetime=0,
            auth_refresh_percentage=0,
            verify=verify,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=timeout,
            retries=retries,
        )

    def _authenticate(self) -> None:  # type: ignore
        """
        Store the API token in the `x-token-id` header.
        """
        self.headers["x-token-id"] = self.token

    def _refresh_auth(self) -> None:
        """
        No dedicated authentication token refresh mechanism is available for Cisco Cyber Vision.
        """
        pass

    @property
    def is_authenticated(self):
        """
        Check if the client is authenticated.
        """
        return self.token is not None

    def get(
        self,
        path: str,
        *,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Send an HTTP `GET` request to the specified path.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.
        """

        response = self.request(
            "GET",
            path,
            data=None,
            params=params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
            is_auth_endpoint=False,
            auth=None,
        )

        return response

    def post(
        self,
        path: str,
        *,
        data: str | dict | list | None,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Send an HTTP `POST` request to the specified path.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        data : str | dict | list | None
            Request payload as JSON string or Python list/dict object.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.
        """

        response = self.request(
            "POST",
            path,
            data=data,
            params=params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
            is_auth_endpoint=False,
            auth=None,
        )

        return response

    def get_all(
        self,
        path: str,
        *,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
        page_size: int = 1000,
    ) -> list[dict]:
        """
        Retrieve all paginated results from a Cisco Cyber Vision endpoint.

        Pagination starts at page `1` and uses the query parameter `size`
        for page length.

        The end of the result set is detected when a page returns fewer
        items than the configured page size.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        page_size : int, default=1000
            Number of objects to request per page.

        Returns
        -------
        list[dict]
            A list containing all objects returned by the endpoint.

        Raises
        ------
        ValueError
            If page_size is less than 1.

        ValueError
            If a page response is not a JSON array.
        """

        if page_size < 1:
            raise ValueError("page_size must be greater than 0")

        page = 1
        all_items: list[dict] = []

        while True:
            response = self.get_page(
                path=path,
                page=page,
                page_size=page_size,
                params=params,
                path_params=path_params,
                headers=headers,
                timeout=timeout,
            )

            page_items = response.json()

            if not isinstance(page_items, list):
                raise ValueError("Expected paginated response body to be a JSON array")

            all_items.extend(page_items)

            if len(page_items) < page_size:
                break

            page += 1

        return all_items

    def get_page(
        self,
        path: str,
        *,
        page: int,
        page_size: int,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Retrieve a specific page of data from a Cisco Cyber Vision endpoint.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        page : int
            Page number to retrieve. Page numbering starts at `1`.

        page_size : int
            Number of objects to request per page.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.

        Raises
        ------
        ValueError
            If page is less than 1.

        ValueError
            If page_size is less than 1.
        """

        if page < 1:
            raise ValueError("page must be greater than 0")

        if page_size < 1:
            raise ValueError("page_size must be greater than 0")

        merged_params: dict = {}
        if isinstance(params, dict):
            merged_params.update(params)

        merged_params["page"] = page
        merged_params["size"] = page_size

        response = self.get(
            path,
            params=merged_params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
        )

        return response

    def put(
        self,
        path: str,
        *,
        data: str | dict | list | None,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Send an HTTP `PUT` request to the specified path.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        data : str | dict | list | None
            Request payload as JSON string or Python list/dict object.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.
        """

        response = self.request(
            "PUT",
            path,
            data=data,
            params=params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
            is_auth_endpoint=False,
            auth=None,
        )

        return response

    def patch(
        self,
        path: str,
        *,
        data: str | dict | list | None,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Send an HTTP `PATCH` request to the specified path.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        data : str | dict | list | None
            Request payload as JSON string or Python list/dict object.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.
        """

        response = self.request(
            "PATCH",
            path,
            data=data,
            params=params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
            is_auth_endpoint=False,
            auth=None,
        )

        return response

    def delete(
        self,
        path: str,
        *,
        data: str | dict | list | None = None,
        params: dict | None = None,
        path_params: dict | None = None,
        headers: dict | None = None,
        timeout: int | None = None,
    ) -> ResponseMapping | ResponseSequence:
        """
        Send an HTTP `DELETE` request to the specified path.

        Parameters
        ----------
        path : str
            The API endpoint path to send the request to.

        data : str | dict | list | None, default=None
            Request payload as JSON string or Python list/dict object.

        params : dict | None, default=None
            URL query parameters to include in the request. will be added as `?key=value` pairs in the URL.

        path_params : dict | None, default=None
            Replace placeholders like `{sensorId}` in the URL path with actual values.

            Will be combined with [self.path_params](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.path_params) before sending request.

        headers : dict | None, default=None
            HTTP headers to be sent with the request.

            Will be combined with [self.headers](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.headers) before sending request.

        timeout : int | None, default=None
            Override the standard timeout timer [self.timeout](https://wingpy.automation.wingmen.dk/api/cyber-vision/#wingpy.cisco.cybervision.CiscoCyberVision.timeout) for a single request.

        Returns
        -------
        ResponseMapping | ResponseSequence
            The [`ResponseMapping`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseMapping) or
            [`ResponseSequence`](https://wingpy.automation.wingmen.dk/api/response/#wingpy.response.ResponseSequence) object from the request.
        """

        response = self.request(
            "DELETE",
            path,
            data=data,
            params=params,
            path_params=path_params,
            headers=headers,
            timeout=timeout,
            is_auth_endpoint=False,
            auth=None,
        )

        return response
