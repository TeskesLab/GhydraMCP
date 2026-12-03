"""Batch edit commands."""

import json

import click

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo


@click.group('batch')
def batch():
    """Apply many analysis edits in one transaction.

    The whole batch runs inside one Ghidra transaction, so the first failure
    rolls every edit back.

    \b
    Examples:
        ghydra batch run --file ops.json
        ghydra batch run --op rename_function --arg address=401000 --arg new_name=main
    """
    pass


def _read_operations(file_path):
    """Read the operations of a batch file.

    The file holds either a list of operations, or an object with an
    "operations" list and an optional "stopOnError" flag.

    Returns:
        Tuple of (operations, stop_on_error). stop_on_error is None when the
        file does not say.
    """
    with open(file_path, encoding='utf-8') as handle:
        payload = json.load(handle)

    if isinstance(payload, dict):
        operations = payload.get('operations')
        stop_on_error = payload.get('stopOnError')
    elif isinstance(payload, list):
        operations = payload
        stop_on_error = None
    else:
        raise TypeError(
            'The file must hold a list of operations, or an object with an "operations" list')

    if not isinstance(operations, list):
        raise TypeError(
            'The file must hold a list of operations, or an object with an "operations" list')

    if not operations:
        raise ValueError('The file holds no operations')

    return operations, stop_on_error


def _inline_operation(op, args):
    """Build one operation out of --op and its --arg key=value arguments.

    The values are sent as strings; the server converts the ones that are
    numbers. Keeping them strings also keeps a hex payload (the bytes of
    write_memory) from being read as a number.
    """
    operation = {'op': op}

    for arg in args:
        key, separator, value = arg.partition('=')
        key = key.strip()
        if not separator or not key:
            raise ValueError(f'--arg must be key=value, got: {arg}')
        operation[key] = value

    return operation


@batch.command('run')
@click.option('--file', 'file_path', type=click.Path(exists=True, dir_okay=False),
              help='JSON file with the operations to apply')
@click.option('--op', help='One operation to apply inline (e.g. rename_function)')
@click.option('--arg', 'args', multiple=True,
              help='Argument of the inline operation, as key=value; repeat it for more')
@click.option('--stop-on-error/--no-stop-on-error', default=None,
              help='Roll the whole batch back on the first failure (default), or keep going')
@click.pass_context
def run_batch(ctx, file_path, op, args, stop_on_error):
    """Apply a batch of analysis edits in one transaction.

    The operations come from --file and/or from a single inline --op with its
    --arg key=value arguments; both together are applied in that order. The
    server accepts at most 500 operations per batch.

    \b
    Examples:
        ghydra batch run --file ops.json
        ghydra batch run --op rename_function --arg address=401000 --arg new_name=main
        ghydra batch run --file ops.json --no-stop-on-error
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    operations = []
    file_stop_on_error = None

    try:
        if file_path:
            file_operations, file_stop_on_error = _read_operations(file_path)
            operations.extend(file_operations)
        if op:
            operations.append(_inline_operation(op, args))
    except (OSError, TypeError, ValueError) as e:
        rich_echo(f"[red]Error:[/red] {e}", err=True)
        ctx.exit(1)

    if not operations:
        rich_echo("[red]Error:[/red] Give --file with the operations, or --op with one", err=True)
        ctx.exit(1)

    # The flag wins over the file; without either the server default applies
    # (stop on the first failure).
    if stop_on_error is None:
        stop_on_error = True if file_stop_on_error is None else bool(file_stop_on_error)

    try:
        response = client.post('batch', json_data={
            'operations': operations,
            'stopOnError': stop_on_error
        })
        output = formatter.format_batch_result(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)
