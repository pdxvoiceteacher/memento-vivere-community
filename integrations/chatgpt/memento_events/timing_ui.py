"""Shared presentation of structured timing; no clock, model or storage effects."""
from html import escape


def _choice(key, label, value, choices, prefix):
    allowed = {key for key, _ in choices}
    selected = value if value in allowed else ''
    options = '<option value=""' + (' selected' if not selected else '') + '>Choose</option>'
    options += ''.join('<option value="' + escape(key, quote=True) + '"'
        + (' selected' if selected == key else '') + '>' + escape(text) + '</option>'
        for key, text in choices)
    result = ('<label for="' + prefix + key + '">' + label + '</label><select id="'
        + prefix + key + '" name="' + key + '">' + options + '</select>')
    if value and not selected:
        result += '<small>Previous value needs review: <code>' + escape(value) + '</code>.</small>'
    return result


def clock_hour_controls(values, *, prefix='setup-'):
    every = values.get('hourly_every', '')
    spacing = [(str(n), 'Every ' + str(n) + (' hour' if n == 1 else ' hours'))
               for n in range(1, 25) if 24 % n == 0]
    result = '<div data-clock-hour-controls>'
    result += _choice('hourly_every', 'Hours between clock reminders', every, spacing, prefix)
    result += _choice('hourly_start', 'First hour of the daily pattern',
        values.get('hourly_start', ''), [(f'{n:02}', f'{n:02}:00' + (' (midnight)' if n == 0 else ''))
                                       for n in range(24)], prefix)
    result += _choice('hourly_minute', 'Minute past the hour',
        values.get('hourly_minute', ''), [(f'{n:02}', ':' + f'{n:02}') for n in range(60)], prefix)
    result += ('<small>For a daily clock pattern, choose all three values. Every 2 hours, first hour 00, minute 15 means 00:15, 02:15, 04:15 and so on. '
        'Hour spacing must divide the 24-hour day evenly. The first hour must be less than the spacing. '
        'For an elapsed interval of any supported length, choose Your interval instead. '
        'Older hourly schedules can keep their spacing and first-hour fields empty with minute 00, 15, 30 or 45.</small></div>')
    return result


def timing_summary(values):
    """Describe actual fields without inventing a start instant or authority."""
    cadence = values.get('cadence')
    if cadence == 'hourly':
        return ('Every hour, measured from when you confirm the timing; not aligned to a clock minute. '
                'The existing anchor remains unchanged until confirmation.')
    if cadence == 'interval':
        return ('Every ' + values['interval_value'] + ' ' + values['interval_unit']
            + ', measured from when you confirm the timing. This is not aligned to a clock minute.')
    if cadence == 'daily':
        return 'Every day at ' + values['time'] + ' in ' + values['timezone'] + '.'
    if cadence == 'hourly_wall':
        every, start = values.get('hourly_every', ''), values.get('hourly_start', '')
        if every and start:
            try:
                step, phase = int(every), int(start)
                if not 1 <= step <= 24 or 24 % step or not 0 <= phase < step:
                    raise ValueError('Invalid clock pattern')
            except (ValueError, TypeError):
                return 'Clock-hour pattern needs review.'
            times = ', '.join(f'{hour:02}:' + values['hourly_minute'] for hour in range(phase, 24, step))
            return ('Every ' + every + (' hour' if step == 1 else ' hours') + ' on the local clock: '
                    + times + ' each day in ' + values['timezone'] + '. '
                    'Missing daylight-saving times are skipped; repeated times run only once.')
        return 'Every hour at :' + values['hourly_minute'] + ' in ' + values['timezone'] + '.'
    if cadence == 'once':
        return 'One time at ' + values['once_at'] + ' (including its UTC offset).'
    return 'Timing needs review.'
