import unittest

from commands import CommandError, CommandRegistry


class CommandRegistryTests(unittest.TestCase):
    def test_dispatch_parses_arguments_and_is_case_insensitive(self):
        registry = CommandRegistry()
        calls = []
        registry.register("inspect", calls.append)

        self.assertTrue(registry.dispatch('/INSPECT target "two words"'))
        self.assertEqual(calls, [["target", "two words"]])

    def test_regular_message_is_not_dispatched(self):
        registry = CommandRegistry()

        self.assertFalse(registry.dispatch("hello"))

    def test_unregistered_command_reports_error(self):
        registry = CommandRegistry()

        with self.assertRaisesRegex(CommandError, "Unknown command: /missing"):
            registry.dispatch("/missing")

    def test_metadata_is_available_in_name_order(self):
        registry = CommandRegistry()
        registry.register("zeta", lambda _args: None, description="Last")
        registry.register(
            "alpha",
            lambda _args: None,
            description="First",
            usage="/alpha",
        )

        self.assertEqual(
            [(command.name, command.description, command.usage)
             for command in registry.commands],
            [("alpha", "First", "/alpha"), ("zeta", "Last", "")],
        )

    def test_duplicate_names_are_rejected_case_insensitively(self):
        registry = CommandRegistry()
        registry.register("inspect", lambda _args: None)

        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register("INSPECT", lambda _args: None)

    def test_format_help_lists_registered_commands(self):
        registry = CommandRegistry()
        registry.register(
            "help",
            lambda _args: None,
            description="List available slash commands",
            usage="/help",
        )
        registry.register("inspect", lambda _args: None)

        self.assertEqual(
            registry.format_help(),
            "Available commands:\n"
            "/help - List available slash commands\n"
            "/inspect",
        )


if __name__ == "__main__":
    unittest.main()
