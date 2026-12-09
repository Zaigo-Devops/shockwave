from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest import skipUnless
from unittest.mock import Mock, patch

import stripe
from django.contrib.auth.models import User
from django.db import connection, connections
from django.test import TransactionTestCase
from rest_framework.test import APIRequestFactory, force_authenticate

from sw_admin_app.models import Subscription, UserProfile
from sw_api_app.views import subscription_payment_intent


class StripeSignupTests(TransactionTestCase):
    def setUp(self):
        self.user = User.objects.create(username='buyer')
        UserProfile.objects.create(user_id=self.user, stripe_customer_id='cus_test')
        self.remote = []
        self.create = self.mock('stripe.Subscription.create', side_effect=self.create_remote)
        self.listing = self.mock('stripe.Subscription.list', side_effect=lambda **kw: Mock(
            auto_paging_iter=lambda: iter(self.remote)))
        self.mock('stripe.Subscription.retrieve', side_effect=lambda sid, **kw: next(
            sub for sub in self.remote if sub.id == sid))
        self.mock('create_product', return_value=Mock(id='prod_test'))
        self.mock('create_price', side_effect=lambda *args: Mock(id=f'price_{len(self.remote)}'))
        self.mock('stripe_ephemeral_key', return_value='ephemeral')

    def mock(self, name, **kwargs):
        patcher = patch('sw_api_app.views.' + name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def create_remote(self, **kwargs):
        sub = stripe.util.convert_to_stripe_object({
            'id': f'sub_{len(self.remote)}', 'status': 'incomplete', 'metadata': kwargs['metadata'],
            'items': {'data': [{'price': {'id': kwargs['items'][0]['price'],
                                          'product': 'prod_test', 'unit_amount': 499}}]},
            'latest_invoice': {'payment_intent': {'id': 'pi_test', 'client_secret': 'secret'}},
        })
        self.remote.append(sub)
        return sub

    def checkout(self):
        request = APIRequestFactory().post('/subscription_intent/')
        force_authenticate(request, user=self.user, token={'user_id': self.user.pk})
        return subscription_payment_intent(request)

    @skipUnless(connection.features.has_select_for_update, 'Requires database row locks')
    def test_simultaneous_signups_share_one_subscription(self):
        start = Barrier(2)

        def signup():
            try:
                start.wait(timeout=10)
                return self.checkout().data['stripe_subscription_id']
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as workers:
            futures = [workers.submit(signup) for _ in range(2)]
            self.assertEqual([f.result(timeout=20) for f in futures], ['sub_0', 'sub_0'])
        self.create.assert_called_once()
        self.assertEqual(Subscription.objects.count(), 1)

    def test_lost_response_reconciles_existing_subscription(self):
        def lose_response(**kwargs):
            self.create_remote(**kwargs)
            raise stripe.error.APIConnectionError('timeout')

        self.create.side_effect = lose_response
        self.assertEqual(self.checkout().status_code, 503)
        reserved = Subscription.objects.get()
        self.assertIsNone(reserved.stripe_subscription_id)
        self.assertEqual(self.checkout().data['subscription_id'], reserved.pk)
        self.create.assert_called_once()
        reserved.refresh_from_db()
        self.assertEqual(reserved.stripe_subscription_id, 'sub_0')

    def test_retry_uses_same_price_and_idempotency_key(self):
        self.create.side_effect = stripe.error.APIConnectionError('timeout')
        self.assertEqual(self.checkout().status_code, 503)
        self.create.side_effect = self.create_remote
        self.assertEqual(self.checkout().status_code, 200)
        self.assertEqual(self.create.call_args_list[0], self.create.call_args_list[1])
        self.assertTrue(self.create.call_args.kwargs['idempotency_key'])

    def test_lookup_failure_blocks_creation(self):
        self.listing.side_effect = stripe.error.APIConnectionError('timeout')
        self.assertEqual(self.checkout().status_code, 503)
        self.create.assert_not_called()

    def test_active_blocks_signup_and_canceled_allows_new_signup(self):
        first = self.checkout().data
        self.remote[0].status = 'active'
        self.assertEqual(self.checkout().data['message'], 'This App is already Subscribed')
        Subscription.objects.filter(pk=first['subscription_id']).update(status=1, app_subscribed=True)
        self.remote[0].status = 'canceled'
        second = self.checkout().data
        self.assertNotEqual(first['stripe_subscription_id'], second['stripe_subscription_id'])
        self.assertEqual(self.create.call_count, 2)

    def test_existing_non_stripe_access_blocks_checkout(self):
        Subscription.objects.create(user_id=self.user, status=1, app_subscribed=True)
        self.assertEqual(self.checkout().data['message'], 'This App is already Subscribed')
        self.listing.assert_not_called()
        self.create.assert_not_called()

    def test_untracked_active_subscription_takes_priority_over_incomplete(self):
        existing = self.create_remote(items=[{'price': 'older'}], metadata={'new_subscription': 'true'})
        existing.status = 'active'
        self.create_remote(items=[{'price': 'pending'}], metadata={'new_subscription': 'true'})
        self.remote.reverse()
        self.assertEqual(self.checkout().data['message'], 'This App is already Subscribed')
        self.create.assert_not_called()
