"""Caller-facing SDK tools for approved appointment bookings."""

from livekit.agents import RunContext, ToolError, function_tool

if __package__:
    from .appointments import BookingService
    from .booking_api import BookingAPI
else:
    from appointments import BookingService
    from booking_api import BookingAPI

BOOKING_INSTRUCTIONS = """
Call check_appointment_slots first. Clarify ambiguous dates in the business timezone.
Offer only returned times. Use next_cursor as after to get later slots on the same date.
Read back the chosen date, time, timezone, and customer name, then wait for the caller's
answer. Call book_appointment with confirmed=true only after explicit caller confirmation.
If messaging is available, verify the phone number and ask separately for permission
to send a text on the configured channel. Set send_confirmation=true only with permission.
Only report a booking as confirmed when the tool returns status=confirmed. If pending
or review, give the reference and explain that the business must verify the booking.
If a slot fails, check availability again. Never automatically book an alternative time.
A pending text is queued. An accepted text still has no delivery receipt.
Refer email, cancellation, and rescheduling requests to the business.
""".strip()


def caller_turn(context: RunContext) -> str | None:
    for item in reversed(context.session.history.items):
        if item.type == "message" and item.role == "user":
            return item.id
    return None


def appointment_tools(config, call_id):
    if config is None:
        return []
    service = BookingService(config)
    # Keep offers private to this job. The model cannot choose the turn identifier.
    offers = {}

    @function_tool
    async def check_appointment_slots(
        context: RunContext, date: str, after: str = ""
    ) -> dict:
        """Find available times on a business-local ISO date (YYYY-MM-DD).

        Args:
            date: Requested date in the business timezone.
            after: Optional next_cursor from a prior result to get later slots that day.
        """
        try:
            async with BookingAPI(config) as api:
                result = await service.available(date, api, after=after)
            turn = caller_turn(context)
            for slot in result["slots"]:
                offers[slot] = turn
            return result
        except ValueError as error:
            raise ToolError(str(error)) from error
        except Exception as error:
            raise ToolError(
                "Calendar availability is unavailable. Ask the business to confirm; do not guess."
            ) from error

    @function_tool
    async def book_appointment(
        context: RunContext,
        start_time: str,
        customer_name: str,
        confirmed: bool,
        email: str = "",
        phone: str = "",
        send_confirmation: bool = False,
    ) -> dict:
        """Book a returned offset-bearing ISO time after explicit caller confirmation.

        Args:
            start_time: Exact timestamp returned by check_appointment_slots.
            customer_name: Name confirmed by the caller.
            confirmed: True only after the caller approves the exact date/time.
            email: Optional caller-provided contact email; no invitation email is sent.
            phone: Optional verified E.164 phone number, required for text confirmation.
            send_confirmation: True only if the caller consents to an SMS/WhatsApp confirmation.
        """
        if start_time not in offers:
            raise ToolError(
                "Check availability and offer a returned time before booking."
            )
        turn = caller_turn(context)
        if not turn or turn == offers[start_time]:
            raise ToolError("Read back the time and wait for the caller to confirm it.")
        try:
            async with BookingAPI(config) as api:
                return await service.book(
                    call_id,
                    start_time,
                    customer_name,
                    email,
                    phone,
                    confirmed,
                    send_confirmation,
                    api,
                )
        except ValueError as error:
            raise ToolError(str(error)) from error
        except Exception as error:
            raise ToolError(
                "Booking could not be confirmed. Do not promise an appointment; ask the business to check."
            ) from error

    return [check_appointment_slots, book_appointment]
