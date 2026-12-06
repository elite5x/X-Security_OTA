"""Public-runner transport probe only: does NOT verify or qualify feed content."""
import argparse
import json
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from tools.package import check_url

HOSTS = frozenset({'github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
                   'release-assets.githubusercontent.com'})


class RedirectPolicy(HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, HOSTS)
        self.chain.append(newurl.split('?', 1)[0])  # never log signed query strings
        if len(self.chain) > 3:
            raise ValueError('client redirect limit exceeded')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, etag=None):
    check_url(url, HOSTS)
    policy = RedirectPolicy()
    req = Request(url, headers={'If-None-Match': etag} if etag else {})
    try:
        with build_opener(policy).open(req, timeout=60) as response:
            body = response.read(256 * 1024 + 1)
            if len(body) > 256 * 1024:
                raise ValueError('metadata exceeds client cap')
            return response.status, response.headers.get('ETag'), policy.chain
    except HTTPError as error:
        if error.code == 304:
            return 304, None, policy.chain
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('url')
    args = p.parse_args()
    status, etag, chain = get(args.url)
    if status != 200:
        raise ValueError('initial GET must return 200')
    second, _, second_chain = get(args.url, etag) if etag else (None, None, [])
    print(json.dumps(dict(firstStatus=status, etagPresent=bool(etag), secondStatus=second,
                          conditionalGetObserved=bool(etag) and second == 304,
                          firstRedirects=chain, secondRedirects=second_chain,
                          signatureVerified=False)))
    if not etag or second != 304:
        raise ValueError('200→304 not observed; unconditional signed fetch fallback required')


if __name__ == '__main__':
    main()
