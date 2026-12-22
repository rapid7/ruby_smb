# The server requires a default internal encoding to handle the strings from clients, see examples/file_server.rb
RSpec.shared_context 'with a default internal encoding' do
  around(:each) do |example|
    default_internal, verbose = Encoding.default_internal, $VERBOSE
    $VERBOSE = nil # changing the encoding emits a warning when verbose
    Encoding.default_internal = 'UTF-8'
    example.run
  ensure
    Encoding.default_internal = default_internal
    $VERBOSE = verbose
  end
end
