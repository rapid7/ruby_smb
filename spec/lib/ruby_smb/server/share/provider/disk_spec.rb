RSpec.describe RubySMB::Server::Share::Provider::Disk do
  let(:name) { 'share' }
  let(:path) { Dir.getwd }
  subject(:share_provider) { described_class.new(name, path) }

  it { is_expected.to respond_to :name }
  it { is_expected.to respond_to :path }
  it { is_expected.to respond_to :type }

  describe '#TYPE' do
    it 'is TYPE_DISK' do
      expect(described_class::TYPE).to eq RubySMB::Server::Share::TYPE_DISK
    end
  end

  describe '#initialize' do
    it 'sets the name' do
      expect(share_provider.name).to eq name
    end

    it 'sets the path' do
      expect(share_provider.path).to be_a Pathname
      expect(share_provider.path).to eq Pathname.new(path)
    end

    it 'sets the type correctly' do
      expect(share_provider.type).to eq RubySMB::Server::Share::TYPE_DISK
    end

    it 'raises an ArgumentError for an invalid path' do
      # __FILE__ is not a directory so it's invalid
      expect { described_class.new(name, __FILE__) }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe RubySMB::Server::Share::Provider::Disk::Processor do
  let(:session) { RubySMB::Server::Session.new(rand(0xffffffff)) }
  let(:share_provider) { RubySMB::Server::Share::Provider::Disk.new('share', Dir.getwd) }
  subject(:share_processor) { described_class.new(share_provider, nil, session) }

  it { is_expected.to respond_to :provider }

  describe '#maximal_access' do
    # no path specified should be the root of the share
    context 'with no path specified' do
      let(:maximal_access) { share_processor.maximal_access }
      it 'is a FileAccessMask' do
        expect(maximal_access).to be_a RubySMB::SMB2::BitField::FileAccessMask
      end

      it 'marks the data as readable' do
        expect(maximal_access.read_data).to eq 1
      end

      it 'marks the data attributes as readable' do
        expect(maximal_access.read_attr).to eq 1
      end
    end
  end

  describe '#do_transactions2_smb1' do
    include_context 'with a default internal encoding'

    let(:local_path) { Pathname.new(__FILE__) }
    let(:share_provider) { RubySMB::Server::Share::Provider::Disk.new('share', local_path.dirname.to_s) }

    context 'when querying SMB_QUERY_FILE_ALL_INFO' do
      let(:request) do
        packet = RubySMB::SMB1::Packet::Trans2::QueryPathInformationRequest.new
        packet.smb_header.flags2.unicode = 1
        packet.data_block.trans2_parameters.information_level = RubySMB::SMB1::Packet::Trans2::QueryInformationLevel::SMB_QUERY_FILE_ALL_INFO
        packet
      end
      let(:info) do
        response = share_processor.do_transactions2_smb1(request)
        expect(response.smb_header.nt_status).to eq WindowsError::NTStatus::STATUS_SUCCESS
        RubySMB::SMB1::Packet::Trans2::QueryInformationLevel::QueryFileAllInfo.read(response.data_block.trans2_data.buffer)
      end

      it 'returns the information for a file' do
        request.data_block.trans2_parameters.filename = local_path.basename.to_s
        expect(info.standard_info.end_of_file).to eq local_path.size
        expect(info.standard_info.directory).to eq 0
        expect(info.basic_info.ext_file_attributes.directory).to eq 0
        expect(info.basic_info.last_write.to_time.to_i).to eq local_path.mtime.to_i
        expect(info.file_name).to eq local_path.basename.to_s.encode('UTF-16LE')
      end

      it 'returns the information for a directory' do
        request.data_block.trans2_parameters.filename = 'virtual_disk'
        expect(info.standard_info.directory).to eq 1
        expect(info.basic_info.ext_file_attributes.directory).to eq 1
      end

      it 'places the fields at the offsets defined by MS-CIFS' do
        info = RubySMB::SMB1::Packet::Trans2::QueryInformationLevel::QueryFileAllInfo.new(file_name: 'test')
        expect(info.standard_info.abs_offset).to eq 40
        expect(info.ea_size.abs_offset).to eq 64
        expect(info.file_name_length).to eq 8
        expect(info.file_name.abs_offset).to eq 72
      end
    end
  end
end
