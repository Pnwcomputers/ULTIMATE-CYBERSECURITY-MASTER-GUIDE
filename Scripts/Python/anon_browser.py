import http.cookiejar
import mechanicalsoup
import random
import time


class AnonBrowser(mechanicalsoup.StatefulBrowser):
    """ This class is not part of the original code of Violent
    Python. It used the deprecated 'mechanize' library for Python 2
    to perform the same task. A new solution using the MechanicalSoup
    library has been implemented here by EONRaider.
    https://github.com/EONRaider """

    def __init__(self, proxies=None, user_agents=None):
        super().__init__()
        self.proxies = [] if proxies is None else proxies
        self.session.proxies = {}
        self.user_agents = list(user_agents or []) + ['Mozilla/4.0 ', 'FireFox/6.01',
                                                      'ExactSearch', 'Nokia7110/1.0']
        self.cookie_jar = http.cookiejar.CookieJar()
        self.set_cookiejar(self.cookie_jar)
        self.anonymize()

    def clear_cookies(self):
        self.cookie_jar = http.cookiejar.CookieJar()
        self.set_cookiejar(self.cookie_jar)

    def change_user_agent(self):
        # set_user_agent() changes the header that is sent; assigning an attribute does not
        self.set_user_agent(random.choice(self.user_agents))

    def change_proxy(self):
        if self.proxies:
            random_proxy = random.choice(self.proxies)
            # Both schemes: with only 'http', https:// pages would be fetched directly
            self.session.proxies = {'http': random_proxy, 'https': random_proxy}

    def anonymize(self, sleep=False):
        self.clear_cookies()
        self.change_user_agent()
        self.change_proxy()

        if sleep:
            time.sleep(60)
