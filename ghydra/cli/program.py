"""Undo and redo commands for the current program."""

import click

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo


@click.group('program')
def program():
    """The undo history of the current program.

    The transactions the plugin wrote are named, so the undo stack reads as
    the list of the edits that can be taken back.

    \b
    Examples:
        ghydra program undo-state
        ghydra program undo --steps 2
        ghydra program redo
    """
    pass


@program.command('undo-state')
@click.pass_context
def undo_state(ctx):
    """Show what can be undone and redone.

    \b
    Example:
        ghydra program undo-state
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        response = client.get('program/undo-state')
        output = formatter.format_undo_state(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@program.command('undo')
@click.option('--steps', type=int, default=1,
              help='How many transactions to undo (default: 1)')
@click.pass_context
def undo(ctx, steps):
    """Undo transactions of the current program.

    \b
    Examples:
        ghydra program undo
        ghydra program undo --steps 3
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        response = client.post('program/undo', params={'steps': steps})
        output = formatter.format_undo_result(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@program.command('redo')
@click.option('--steps', type=int, default=1,
              help='How many transactions to redo (default: 1)')
@click.pass_context
def redo(ctx, steps):
    """Redo transactions of the current program.

    \b
    Examples:
        ghydra program redo
        ghydra program redo --steps 3
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        response = client.post('program/redo', params={'steps': steps})
        output = formatter.format_undo_result(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)
