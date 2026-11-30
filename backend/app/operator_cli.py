"""Operator CLI: `python -m compliance_os create-superadmin` and manual B2B activation.

WHY A CLI AND NOT AN ENDPOINT
Creating the FIRST superadmin cannot be done through the API: every endpoint that could grant
the role requires a superadmin to exist already. Chicken-and-egg is resolved by giving the
person with shell access on the host a command. It is also the right threat model -- whoever can
run this can read the database anyway, so it grants no privilege that was not already available.

WHY MANUAL ACTIVATION EXISTS AT ALL
Most Moroccan and West African B2B deals close by BANK TRANSFER (virement) or invoice, not by
card. If the only way to activate a plan were Stripe Checkout, the operator could sell the
product and then be unable to switch it on -- and would end up hand-editing rows. A first-class
command plus a superadmin endpoint makes that a supported, audited operation.

WHAT MANUAL ACTIVATION DELIBERATELY DOES NOT DO
It does not fake a Stripe subscription. `provider` is recorded as `manual` and `subscription_id`
stays empty, so a later support question ("why is this tenant not paying Stripe?") has an answer
in the data. Writing a fake Stripe id would corrupt any future reconciliation.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import getpass
import sys


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def create_superadmin(email: str, password: str, tenant_name: str = "KratoSsec Operations") -> int:
    """Create (or promote) a platform-operator account. Returns a process exit code.

    The operator lives in its OWN tenant. Putting an operator inside a customer's tenant would
    give them a seat in a workspace they audit, which is a separation-of-duties failure an
    auditor will flag.
    """
    from sqlalchemy import select

    from . import models, security
    from .db import SessionLocal, init_db

    init_db()
    s = SessionLocal()
    try:
        existing = s.execute(
            select(models.User).where(models.User.email == email.lower())
        ).scalars().first()
        if existing is not None:
            # Promote rather than duplicate: two rows for one person would split their audit
            # trail and make "who did this" ambiguous.
            existing.role = "superadmin"
            existing.email_verified = True
            s.commit()
            print("promoted existing account %s to superadmin" % email)
            return 0

        tenant = models.Tenant(name=tenant_name, slug="ops-" + _now().strftime("%Y%m%d%H%M%S"))
        s.add(tenant)
        s.flush()
        user = models.User(
            tenant_id=tenant.id,
            email=email.lower(),
            password_hash=security.hash_password(password),
            role="superadmin",
            email_verified=True,
        )
        s.add(user)
        s.commit()
        print("created superadmin %s in tenant %s" % (email, tenant.id))
        return 0
    except Exception as exc:  # noqa: BLE001 - CLI must report, not traceback at the operator
        s.rollback()
        print("failed: %s" % exc, file=sys.stderr)
        return 1
    finally:
        s.close()


def activate_manual(
    tenant_slug: str,
    plan_id: str,
    interval: str = "month",
    note: str = "bank transfer",
    expires_days: int = 0,
) -> int:
    """Activate or change a tenant's plan WITHOUT a payment provider.

    `expires_days` > 0 writes a `current_period_end`, which is how a comped trial stops working
    on its own. Leaving it 0 means "no end date" -- appropriate for a paid annual invoice that
    the operator will re-confirm next year, and explicit rather than accidental.
    """
    from sqlalchemy import select

    from . import models, models_billing
    from .db import SessionLocal, init_db
    from .routers.billing import PLANS_BY_ID

    if plan_id not in PLANS_BY_ID:
        print(
            "unknown plan %r; choose one of: %s"
            % (plan_id, ", ".join(sorted(PLANS_BY_ID))),
            file=sys.stderr,
        )
        return 2

    init_db()
    s = SessionLocal()
    try:
        tenant = s.execute(
            select(models.Tenant).where(models.Tenant.slug == tenant_slug)
        ).scalars().first()
        if tenant is None:
            print("no tenant with slug %r" % tenant_slug, file=sys.stderr)
            return 2

        sub = s.execute(
            select(models_billing.TenantSubscription).where(
                models_billing.TenantSubscription.tenant_id == tenant.id
            )
        ).scalars().first()
        if sub is None:
            sub = models_billing.TenantSubscription(tenant_id=tenant.id)
            s.add(sub)

        plan = PLANS_BY_ID[plan_id]
        sub.provider = "manual"
        sub.plan_id = plan_id
        sub.interval = interval
        sub.currency = "MAD"
        sub.unit_amount = int(
            plan.get("price_mad_annual") if interval == "year" else plan.get("price_mad", 0)
        ) or 0
        # `active` is the same string Stripe uses, so entitlement checks need no special case.
        sub.status = "active"
        sub.current_period_end = (
            _now() + _dt.timedelta(days=expires_days) if expires_days else None
        )
        sub.updated_at = _now()
        s.commit()
        print(
            "activated %s on tenant %s (provider=manual, note=%s)"
            % (plan_id, tenant_slug, note)
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        s.rollback()
        print("failed: %s" % exc, file=sys.stderr)
        return 1
    finally:
        s.close()


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m compliance_os",
        description="KratoSsec operator commands",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ca = sub.add_parser("create-superadmin", help="create or promote a platform operator")
    ca.add_argument("--email", required=True)
    ca.add_argument(
        "--password",
        default="",
        help="omit to be prompted; passing it on the command line leaves it in shell history",
    )
    ca.add_argument("--tenant-name", default="KratoSsec Operations")

    am = sub.add_parser("activate-manual", help="activate a plan for a bank-transfer client")
    am.add_argument("--tenant-slug", required=True)
    am.add_argument("--plan", required=True)
    am.add_argument("--interval", default="month", choices=["month", "year"])
    am.add_argument("--note", default="bank transfer")
    am.add_argument("--expires-days", type=int, default=0)

    args = parser.parse_args(argv)

    if args.command == "create-superadmin":
        pw = args.password
        if not pw:
            pw = getpass.getpass("Password for %s: " % args.email)
            confirm = getpass.getpass("Confirm: ")
            if pw != confirm:
                print("passwords do not match", file=sys.stderr)
                return 2
        if len(pw) < 12:
            # 12, not 8: this account can reach every tenant's data.
            print("password must be at least 12 characters", file=sys.stderr)
            return 2
        return create_superadmin(args.email, pw, args.tenant_name)

    if args.command == "activate-manual":
        return activate_manual(
            args.tenant_slug, args.plan, args.interval, args.note, args.expires_days
        )

    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
