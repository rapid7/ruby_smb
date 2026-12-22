module RubySMB
  module SMB1
    module Packet
      module Trans2
        # SMB_QUERY_FILE_ALL_INFO Class as defined in
        # [2.2.8.3.10 SMB_QUERY_FILE_ALL_INFO](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/162baf45-4201-4b07-a397-060e868599d7)
        module QueryInformationLevel
          class QueryFileAllInfo < BinData::Record
            CLASS_LEVEL = SMB_QUERY_FILE_ALL_INFO
            endian :little

            query_file_basic_info    :basic_info
            query_file_standard_info :standard_info
            uint16                   :reserved,         label: 'Reserved'
            uint32                   :ea_size,          label: 'Extended Attributes Size'
            uint32                   :file_name_length, label: 'File Name Length', initial_value: -> { file_name.do_num_bytes }
            string16                 :file_name,        label: 'File Name', read_length: -> { file_name_length }
          end
        end
      end
    end
  end
end
